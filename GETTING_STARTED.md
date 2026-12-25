# BruceEDR - Build, Install & Beta-Test Guide

This walks you from source to a running beta, using **Visual Studio 2022**. CLI
equivalents are given where useful. Read section 0 first.

Just want to run it? Install `BruceEDR-v<version>-win-x64.msi` from the releases page
instead; see the README's Quick start.

---

## 0. Where it is safe to run what (read this)

BruceEDR is a **teaching framework**: a hardened prototype you can read, change and learn from.
It does **not** replace Windows Defender or a commercial EDR, so keep Defender on, and nothing here
has been run against live malware. It watches one machine at a time and cannot see below what
Windows event tracing (ETW) reports. Where you run it decides how much it can hurt:

| Where | What it does | Safe to run on |
| --- | --- | --- |
| **Replay** (the set-up screen's "Replay a recorded attack", or `BruceEDR.exe --selftest`) | Plays a recorded attack through the real engine. No monitor starts, nothing on this machine is read or touched, and the process ids are made up. | **Any Windows PC.** The desktop app still asks for administrator rights because its manifest requires them; replay does not use them. `--selftest` needs none. |
| **Monitor mode** (the default) | Watches this machine for real, scores what it sees and shows what it *would* have done. It takes no action on its own; buttons you press yourself (Suspend, End process) still work. It runs elevated, and the runs it saves hold command lines and paths. | **A test VM, or a spare PC you own and can restart**, after you have tried replay. Not the PC you work on. |
| **Enforce mode** and the **kernel driver** | Enforce suspends, firewall-blocks, vaults files and can end processes by itself, and a wrong guess can freeze software you need. The driver refuses file access inside Windows and is signed with a lab certificate only. | **A disposable VM with a snapshot**, never a machine you care about. |

New to EDR and SOC work? Start with [`docs/FIRST_HOUR.md`](docs/FIRST_HOUR.md), a guided hour of
replays, and keep [`docs/GLOSSARY.md`](docs/GLOSSARY.md) open. When you want to change what it
detects, [`docs/FIRST_RULE.md`](docs/FIRST_RULE.md) writes a rule with you.

This guide builds BruceEDR from source and then walks the beta loop, which is mostly the third
row: **do sections 5 to 9 in a disposable Windows 10/11 x64 VM** (Hyper-V, VMware or VirtualBox),
and **take a snapshot first** so you can roll back. If you only want to see it work, install the
MSI and use replay, as the README's Quick start says.

- BruceEDR starts in **monitor mode** (`response.mode: "monitor"`): it detects and
  logs what it would have done, and acts on nothing. Containment only happens after
  you switch to **enforce** on the set-up screen, in Settings, or in the config.
- Keep `autoKill` = `false` (the default) during early testing. With it off, a contain
  verdict suspends the process and you decide, so a false positive can be released. It does
  not switch off every end: the built-in playbook has its own rule, `credential-theft-critical`,
  that also ends a process which is not from a trusted publisher once it reaches score 90 and
  has a credential-dumping technique (T1003), such as opening LSASS (`Response/Playbook.cs`).
  Read the playbook before you enforce; `response.playbookPath` in section 10 points the agent at your own.

---

## 1. Prerequisites

| Need | For |
|------|-----|
| Windows 10/11 x64 (or Server 2019/2022), in a VM | running the agent (ETW + admin) |
| **Visual Studio 2022 17.8+** with the **".NET desktop development"** workload | building the solution |
| .NET 8 SDK | included with that VS workload (or install standalone for CLI) |
| Local **Administrator** rights | ETW kernel session, process access, service control |
| *(optional)* the **C++ x64 tools** in VS 2022 + `nuget.exe` | building the kernel minifilter (section 9) |

Nothing extra is needed for the default build. YARA and the kernel driver are
opt-in (sections 7 and 9).

---

## 2. Get the code onto the VM

1. Get the source into the VM: clone the repository
   (`git clone https://github.com/dboudreau00/BruceEDR-Framework.git`) or download its source zip from
   GitHub, and unzip it. You get a folder containing **`BruceEDR.sln`**. (The `BruceEDR-v<version>-win-x64.zip`
   on the releases page holds only the built program, not the source.)
2. Folder map:
   - `BruceEDR.csproj` - the agent (app)
   - `tests\BruceEDR.Tests\` - the xUnit test project
   - `kernel\BruceFilter\` - the C minifilter (built separately with the WDK)
   - `rules\` - sample YARA rules, and `rules\detection\` - the JSON detection packs
   - `Replay\scenarios\` - detection scenarios replayed by `--selftest`
   - `intel\feeds\` - drop your indicator feeds here
   - `tools\simulate-benign-stealer.ps1` - the safe detection demo
   - `tools\verify.ps1` - build + tests + rules + replay in one command
   - `bruce.config.json` - configuration

---

## 3. Build in Visual Studio

1. **Double-click `BruceEDR.sln`** to open it in Visual Studio 2022.
2. Wait for **NuGet restore** (watch the status bar). If it doesn't start
   automatically: right-click the solution in Solution Explorer -> **Restore
   NuGet Packages**. (First restore needs internet: it pulls TraceEvent,
   System.Management, and Microsoft.Extensions.Hosting[.WindowsServices].)
3. In the top toolbar set the two dropdowns to **`Release`** and **`x64`**.
   (The projects are x64-only; `x64` is the only platform offered.)
4. **Build -> Build Solution** (`Ctrl+Shift+B`). You should get
   **`Build: 6 succeeded, 0 failed`** (the agent, the desktop app, the three companions and the test project).

**Output:** `bin\x64\Release\net8.0-windows\BruceEDR.exe` (plus its DLLs), and the desktop app
under `gui\BruceEDR.Gui\bin\x64\Release\net8.0-windows\`.

> CLI equivalent (same output folders):
> ```
> dotnet build BruceEDR.sln -c Release
> ```
> Building only `BruceEDR.csproj` writes to `bin\Release\net8.0-windows\` instead, a different folder.

---

## Desktop GUI (BruceEDR.Gui)

Besides the console, the solution includes a **WPF desktop app**: a dark
instrument-panel dashboard. It shows current posture, a live table of contained and
flagged processes with one-click **Release / Suspend / End process** and **Allow** (for a
program you trust: it is no longer scored and leaves the list), a live event
feed, and a Settings editor that writes `bruce.config.json` (threshold and
trusted-publisher changes apply live).

### Watchlist: writing your own detections

The **Watchlist** tab is where you name things you have already decided do not belong on
your estate. Each entry matches on one of four things: process **name**, image **path**,
image **SHA-256**, or a **command-line** fragment (names and paths accept `*`/`?` globs),
and picks one of four actions:

| Action | What happens |
|---|---|
| `quarantine` | Contained on sight: suspended and network-blocked the moment it appears, in enforce mode; in monitor mode, the default, it is only reported as *would contain* |
| `warn` | Alert only, no containment |
| `score` | Adds points and lets the normal thresholds decide |
| `allow` | Never scored and kept off the list: for software you installed and trust |

Two things make this more than a blocklist:

- **A `quarantine` entry overrides a trusted signature.** If you name a binary by hand, a
  valid Authenticode chain does not excuse it: that is the whole point of naming it.
- **It cannot be aimed at Windows itself.** Entries resolving to a protected system process
  (`lsass.exe`, `csrss.exe`, `services.exe`, `svchost.exe`, …) are still *reported*, but
  containment is refused, so a typo in a rule cannot bugcheck the host it is defending.

An `allow` entry has to name one exact file: a full **path** with no wildcards, or a
**SHA-256**. A name or a command line is refused, because any program can call itself
`chrome.exe`. The Dashboard's **Allow** button writes one for the selected process: by path
when only administrators can write to its folder; by its path and its publisher when it is
signed and in a folder you can write; and otherwise by the SHA-256 of the file as it is now, so
allow it again after an update. The first two survive the program's updates, unless a folder in
the path carries a version number, such as `app-1.0.9271`. An unsigned file over 1 GB in a
folder you can write is not allowed at all, because BruceEDR does not hash files that large. A file
over 64 MB is hashed in the background, once per version (once per process on a USB or other external disk), so an entry that names its SHA-256 (allow,
contain on sight, an exception, an indicator feed) counts a moment after that version first starts, not before. The
Watchlist tab warns about an allow path a standard user could write to. Remove the entry to
have the program scored again.

Entries live in `bruce.config.json` under `watchlist` and are **hot-reloaded**: saving in
the GUI arms them within a second or two, no restart. Invalid entries are rejected
individually with the reason, and a pattern that would match everything (`*`, `*.exe`) is
refused outright.

```jsonc
"watchlist": {
  "enabled": true,
  "entries": [
    { "match": "name",    "value": "mimikatz",  "action": "quarantine", "note": "red-team tooling" },
    { "match": "hash",    "value": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "action": "quarantine", "note": "IOC from IR-2451" },
    { "match": "cmdline", "value": "-enc",      "action": "score", "score": 25 },
    { "match": "path",    "value": "\\appdata\\local\\temp\\", "action": "warn" },
    { "match": "path",    "value": "C:\\Program Files\\Monitor\\monitor.exe", "action": "allow" }
  ]
}
```

### Network map

The **Network map** plots every observed outbound destination on a world map, grouped by
country and sized by connection volume. Hovering a marker highlights its endpoints in the
side list and vice versa; markers are coloured by severity, and a **dashed ring marks a
destination reached over plaintext HTTP**. Traffic that cannot be placed (local network,
IPv6, unallocated space) is counted in a tray rather than silently dropped.

Geolocation is **fully offline**: BruceEDR makes no network call to build this view,
because asking a third party where an address is would tell them exactly which
infrastructure you are investigating. It resolves the country an address block is
*registered* to, at `/16` resolution, so CDNs and anycast land in the wrong place. Read
`intel/geo/README.md` before drawing any conclusion from a marker.

### Process map, file map and Insights

The sidebar groups the screens: **Monitor** (dashboard, live events, insights), **Investigate**
(incident triage, process map, file map), **Network**, **Learn** and **Configure**. A number on an
entry says there is something to look at there. `Ctrl+K` finds a page by name. `Ctrl+1` to `Ctrl+0`
reach the screens they always did (`Ctrl+1` is incident triage, `Ctrl+4` the dashboard), Learn is
`Ctrl+Shift+H` and `Ctrl+,` opens Settings.

- **Process map** - who started what. Anything flagged, or that made or removed a file, is lit
  up; the colour says whether the engine would contain it. Pick a layout: **Outline** (one row
  per process, the default, readable however deep the chain), **Flow** (left to right) or
  **Radial** (the mind map; above 300 nodes it is drawn as an outline, and the map says so). Scroll to zoom, drag to move, double-click a process to fold or
  unfold what it started, `F` or **Fit** to see all of it. The slider under the map scrubs the
  tree back in time and the play button grows it from the start. Search takes a name, part of a
  command line or path, or a pid. Click a process for its command line, why it was flagged, what
  it started and the files it touched.
- **File map** - what was made, run, renamed and deleted. Group by what happened, by program or
  by folder (by program, the first 60 programs are drawn and a "+N more programs" node opens up
  to 250; narrow with the search box for the rest). A **melted** file (a program that deleted itself after it ran, or deleted by a
  program it started) is orange and drips; one that ran and was then deleted by something else
  is amber. The chips filter by fate, and browser caches and other constant churn are hidden
  until you ask for them. Click a file for its story: who made it, who ran it, who deleted it.
- **Insights** - six views of the same run: activity over time, a heatmap, process lifetimes,
  top processes (by files, network or score), what became of the files, and where connections
  went.
- **Earlier runs** - every run is saved when monitoring stops, to
  `%ProgramData%\BruceEDR\sessions` for the agent and `%LOCALAPPDATA%\BruceEDR\sessions` for the
  app (`telemetry.saveSessions`, `telemetry.sessionsPath`, `telemetry.sessionsKept`). The
  source picker at the top of each screen switches between the live run, a saved run, a
  recorded scenario and a file from another machine; **Earlier runs** on the set-up screen opens
  one without starting anything. Saved runs hold command lines and paths and are locked to SYSTEM,
  Administrators and the account that made them. A command line longer than 4,096 characters is
  cut in the saved run and marked, so that the run can always be opened again.
- **Try it without malware:** replay `melted-dropper` from the set-up screen. It is a
  synthesised dropper that deletes itself, and nothing on your machine is touched.

### Analyst conveniences

- **Incident detail** - the selected process shows its score and why it was flagged
  first, then its parent, start time, image, command line (all selectable, so a pid or a
  path can be copied), ancestry chain and ATT&CK technique chips. **Suspend**, **Release**
  (only for a process BruceEDR suspended) and **End** are pinned at the bottom, and the
  result of the last one stays beside them, with **Allow** for a program you trust. The
  **...** button and the row's right-click menu also hold **Allow**, **Stop one rule for this
  program** (one rule stops counting for it, every other rule keeps watching), **Mark reviewed
  (false positive)**, **Copy report** (a plain-text hand-off for the clipboard) and **Open
  location** (reveals the image in Explorer). Allow is refused for a script host or interpreter
  (PowerShell, cmd, Python and the like), because it would cover every script on the PC; stop
  one rule for it instead, narrowed to the program that starts it or a part of its command line.
  For a browser nobody signed, the same dialog offers `credential-stores`: every rule about stored
  passwords and cookies stops for that program, only below its own profile folder.
  Both kinds of entry live in `bruce.config.json` and on the **Watchlist and exceptions** page,
  where each can be undone.
- **Live events** - each row leads with the reason that scored it, and its process (with
  the pid) is a link that opens it on the Dashboard; search box, severity filter chips with
  live counts, **Pause/Resume** (buffered while paused), **Export** to CSV/JSON, per-row copy.
- **API surface** - search, an *only beaconing* switch, CSV export.
- **Coverage** - techniques grouped by tactic with per-tactic coverage bars and
  links to each MITRE page.
- **Status bar** - monitor health, signals/sec, processed count, p95 detection
  latency, rules/IOCs loaded, uptime, and a dropped-signal warning when the
  app's own engine sheds telemetry (the service writes that warning to its log).
- **Tray icon** - minimizing keeps monitoring from the notification area, and closing the window
  while it monitors asks first (keeping monitoring in the tray is the default). A new detection
  raises one notification per program at
  most every ten minutes, and only while the window is hidden or minimized (switch it off in
  Settings); click it to open that process on the Dashboard.
- **Quality of life** - window size/position and last tab persist, `F5`
  refreshes, `Ctrl+1…0` switch views and `Ctrl+,` opens Settings.

The app opens on a **set-up screen** and monitors nothing until you press **Start
monitoring** (while the BruceEDR service already monitors the PC, it opens on the **Dashboard**, which shows what
the service finds). **Stop monitoring** in the status bar returns to set-up, and offers to resume
any process BruceEDR suspended (stopping never resumes them by itself).

The set-up screen's **Sensitivity** section is the **monitoring profile**: **Aggressive** (warn at 40, contain at
70; flags an unsigned program even for reading its own cookies or settings) or
**Neutral** (warn at 50, contain at 80; a program reading a folder named after itself, such as
`AppData\Roaming\Example Bot\Network\Cookies` for `Example Bot.exe`, is not flagged). Choosing one fills the
two scores, which you can still edit. Neutral still flags that program for reading a browser's or
another app's cookies.

**Set up again** (on the set-up screen) is for starting over without uninstalling. It asks first, then puts
the response mode (monitor), profile (neutral), scores (50 and 80) and trusted publishers back to a fresh
install's, scans what is installed again as on a first start, and saves the config you had as
`bruce.config.json.bak-<date>-<time>` beside it. **Yes** keeps the programs you marked trusted or
untrusted (and the watchlist rules you wrote); **No** also clears those marks. Telemetry, the
Assistant, API Studio, kernel settings and your own watchlist rules are never touched.

Build the solution (section 3), then run it either way:
- **Visual Studio:** right-click **BruceEDR.Gui** in Solution Explorer ->
  **Set as Startup Project**, then **Debug -> Start** (F5). It requests administrator
  rights through its manifest, so a UAC prompt appears automatically.
- **Or** run `BruceEDR.Gui.exe` from
  `gui\BruceEDR.Gui\bin\x64\Release\net8.0-windows\`.

It drives the same engine as the console; use whichever you prefer. The
detection walkthrough below works with either front-end.

---

## 4. Run the unit tests

- In VS: **Test -> Run All Tests** (opens Test Explorer). All 8,202 tests should pass.
  They cover the exfil-chain scoring, the JSON rule engine, ATT&CK mapping, beacon and
  DGA analytics, the process tree (including PID reuse and hostile parent cycles), PE
  parsing against malformed files, indicator feeds, the encrypted quarantine vault,
  ECS/OCSF/CEF serialisation, the whole API Studio stack, the audit hash-chain (incl.
  tamper detection), config clamping, the firewall-name sanitizer, the routable-IP check,
  and the pattern matcher.

> CLI equivalent, or just run everything at once:
> ```
> dotnet test tests\BruceEDR.Tests\BruceEDR.Tests.csproj -c Release
> .\tools\verify.ps1        # build + tests + rule validation + scenario replay
> ```

### 4b. The offline self-test (no admin needed)

This is the fastest way to know the detection content is healthy, and it is the loop to
use when writing rules:

```
BruceEDR.exe --selftest
```

It runs six checks, marked [1], [Scout], [2], [2b], [3] and [4] in its output: the configuration (`bruce.config.json`
beside the exe, or the one `--config` names: any setting it had to change or ignore counts as
a problem), Scout's rules, every JSON rule pack (reporting rule count and ATT&CK coverage), the Sigma rules, the safe-process
lists, and every scenario in `Replay\scenarios\` replayed through a real detection engine on a
simulated clock. A scenario that feeds the engine no signal fails. It prints `self-test PASSED`
and exits 0, or `self-test FAILED with N problem(s)` and exits 1; a check whose folder or file
is missing fails too, unless you pass `--allow-empty`. `--verbose` also prints, for every
scenario, each reason with its points and the rule behind it. It reads your config and rule
files but starts no monitors and needs no elevation, so it is safe to run anywhere.

### 4c. The preflight (no admin needed, more with it)

```
BruceEDR.exe --doctor
```

Where `--selftest` checks the detection content, `--doctor` checks the PC: administrator rights,
the Windows version, the config and who can change it, the folders BruceEDR uses, the service and
its watchdog task, who is monitoring right now, room for the event tracing sessions, the optional
kernel driver, the antivirus Windows reports, the security vendor list, Microsoft Defender's event
log, whether the antivirus bridge runs and what it says it cannot do (`BruceEDR.AvBridge.exe --doctor`
checks each file scanner and the VirusTotal key), where events go and whether the
webhook's secret can be read, whether the control API is exposed, Scout, and disk space. It is
read-only: it starts no monitor, no event tracing session and no service, and changes nothing, so
it is safe on any PC and while BruceEDR is running. Each line is `[ OK ]`, `[INFO]`, `[WARN]` or
`[FAIL]`, and every warning and failure has a `Fix:` line under it. It exits 0 when the PC is
ready, 1 with warnings, 2 with problems. Run it from an administrator prompt to check everything;
without one it says which checks it could not make. Where being sure would mean starting something
(an event tracing session, for example) it reports what can be known without that and says so.

### 4d. Three more checks that start nothing

Each of these looks at one thing the preflight only summarises. None starts monitoring, and each
can run while the service is running.

```
BruceEDR.exe --security-products
BruceEDR.exe --scan C:\Windows\System32\notepad.exe
BruceEDR.exe --test-outputs
```

- `--security-products` lists the antivirus products Windows knows about with their state, and how
  many publishers are on the security vendor list that containment leaves alone. It needs no
  administrator and changes nothing about any product. It exits 0 when a product is protecting the
  PC and 1 when none is. See [`docs/AV_COEXISTENCE.md`](docs/AV_COEXISTENCE.md).
- `--scan <file>` asks every file scanner that is switched on (AMSI, Microsoft Defender's command
  line tool, any scanner you configured) about one file and prints each answer. The file is left
  where it is. It exits 0 when a scanner looked and none detected anything, 3 on a detection, and 2
  when no scanner could answer. Notepad is only an example of a file that is certainly there. See
  [`docs/AV_SCANNING.md`](docs/AV_SCANNING.md).
- `--test-outputs` checks that the incident file can be written and sends one event, marked as a
  test, through every output the config switches on (syslog, the webhook), then prints per output
  what came back and what to fix. On a fresh install both are off, and it says so. See
  [`docs/SIEM.md`](docs/SIEM.md).

Every place BruceEDR meets another product, these included, is on one page:
[`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md).

---

## 5. Run the agent interactively (the main beta loop)

The console agent is opt-in with `--console`. `BruceEDR.exe` with no arguments (a
double-click) opens the desktop app instead and never starts monitoring by itself.

The agent **requires elevation**. `BruceEDR.exe --console` from a normal terminal pops a
**UAC prompt** and relaunches itself elevated. If anything fails at startup the window
stays open with the error and a "Press Enter to close" pause. QuickEdit selection is
turned off while the agent runs (a selection would pause every console write, and the
agent with it) and restored on exit.

**Run it from a folder only administrators can change.** BruceEDR refuses to monitor on a
`bruce.config.json` that a standard user can change (whoever can change that file can switch the
agent off), and a build folder under your own profile is such a place: `--console` and the app's
**Start monitoring** stop with `BruceEDR did not start: config ... is not admin-only`. Replay and
`--selftest` are not affected. So, from an **elevated** prompt in the repository folder, copy the
build output to an admin-only folder once after each build, and run the agent from there:

```
robocopy bin\x64\Release\net8.0-windows "C:\Program Files\BruceEDR-dev" /E
cd /d "C:\Program Files\BruceEDR-dev"
BruceEDR.exe --doctor
```

`--doctor` (section 4c) says whether the folder and the PC are ready and what to fix if not. The
paths below use the build folder for short; use your copy.

For the cleanest experience, run it from an elevated terminal. Pick one:

**Option A - elevated terminal (recommended, simplest):**
1. Open **Windows Terminal** or **cmd** via right-click -> **Run as administrator**.
2. `cd` into the build output folder, e.g.:
   ```
   cd C:\path\to\BruceEDR\bin\x64\Release\net8.0-windows
   ```
3. Run:
   ```
   BruceEDR.exe --console
   ```

**Option B - from Visual Studio:** right-click Visual Studio -> **Run as
administrator**, reopen the solution, make `BruceEDR` the startup project, put
`--console` in **Project -> Properties -> Debug -> Command line arguments**,
then **Debug -> Start Without Debugging** (`Ctrl+F5`). If VS is *not* elevated the
app asks for administrator rights and goes on in a new window that the debugger is not attached to; use Option A.

You should see it start the ETW monitor and print the prompt:
```
[*] BruceEDR active (console mode). Monitors: ETW(process,image,file,network), FileStaging.
bruce>
```

**Console commands:** `list` / `list all`, `info N`, `tree N`, `resume N`, `suspend N`,
`kill N`, `stats`, `metrics`, `reload` (re-read config, rules and intel), `audit` (verify
the tamper-evident log), `attack`, `rules [id]`, `intel`, `surface [pid]`, `api ...`,
`vault ...`, `isolate on|off`, `triage N`, `replay <file>`, `quit`. Type `help` for the
full list.

---

## 6. Trigger a detection safely

With the agent running (section 5), open a **second** elevated PowerShell and run
the harmless simulator. It is in the source tree under `tools\`; the release zip and
the MSI do not include it. If you only want to see a detection, replay a scenario
instead (README, Quick start): it needs no live agent at all.

```
powershell -ExecutionPolicy Bypass -File .\tools\simulate-benign-stealer.ps1
```

It reproduces the **collect -> archive -> exfil** shape without stealing anything:
it writes a dummy file on a path containing `\Google\Chrome\User Data\...\Login
Data` under `%TEMP%`, zips it into `%TEMP%`, and opens/closes a TCP connection to
`1.1.1.1:443`. That reaches the contain score. In **monitor mode** (the
default) BruceEDR records the verdict and logs
`monitor mode, nothing done; enforce would run ... -> Suspend, ...`; nothing is
touched. To watch containment happen, switch to **enforce** first (set-up screen,
Settings, or `"mode": "enforce"` in the config), and BruceEDR will
**suspend that PowerShell process**.

Now switch to the BruceEDR console:
```
bruce> list
  #   PID     SCORE  STATE                NAME
  1   7364    90     contained            powershell.exe
bruce> info 1        # see the full [+points] reason breakdown
bruce> resume 1      # release it  (or:  kill 1)
```

The simulator sleeps ~90s so you can observe and resume it, then cleans up its
dummy files.

> If ETW couldn't start (you'll see it fall back to WMI), file/network events are
> not captured and only process-start heuristics fire - make sure you launched
> elevated.

---

## 7. Optional: build with the YARA engine

YARA is **off by default** so the standard build has no third-party native/API
dependency. To enable it:

```
dotnet build BruceEDR.csproj -c Release -p:EnableYara=true
```
(In Visual Studio, open **Tools -> Command Line -> Developer PowerShell** and run
the same command, or add `<EnableYara>true</EnableYara>` to a
`Directory.Build.props` at the repo root.)

Then set `"memoryScanEngine": "yara"` in `bruce.config.json`. If the installed
dnYara build doesn't match, the agent logs a warning and falls back to the builtin
scanner automatically - it won't crash.

---

## 8. Optional: install as a Windows Service (longer soak testing)

The service host needs a **self-contained** executable so its binPath is the app
itself (not `dotnet.exe`).

1. Publish self-contained:
   ```
   dotnet publish BruceEDR.csproj -c Release -r win-x64 --self-contained true -o publish
   ```
   (VS: right-click the project -> **Publish** -> Folder -> target `win-x64`,
   deployment mode **Self-contained**.)
2. Copy the `publish` folder to `C:\Program Files\BruceEDR` (or install the MSI). The
   service runs as SYSTEM, so `--install` refuses a folder a standard user can write to.
   Then, from an **elevated** prompt:
   ```
   "C:\Program Files\BruceEDR\BruceEDR.exe" --install
   ```
   This registers and starts the `BruceEDR` service (with auto-restart
   recovery) plus a SYSTEM **watchdog** scheduled task. It runs in whatever
   `response.mode` the config says (monitor by default). Add `--config <path>` to use a
   config of your own (in a folder only administrators can write). Running `--install`
   again, and an MSI upgrade or repair, keep it.
3. Verify:
   ```
   sc query BruceEDR
   ```
   Events stream to the configured `incidents.jsonl` and `audit.log`.
4. Remove it when done (the MSI does this too on uninstall and upgrade):
   ```
   "C:\Program Files\BruceEDR\BruceEDR.exe" --uninstall
   ```

> Tamper note: the watchdog + service recovery restart the agent if it crashes or
> is stopped, but an administrator can still kill both. True kill-resistance needs
> PPL/ELAM, which requires Microsoft's anti-malware vendor program (out of scope).

---

## 9. Optional: the kernel minifilter (advanced, lab only)

Real inline prevention: with blocking on, the driver refuses browser profiles and wallets
to every program not trusted for them, and the agent logs each refusal. Built
**separately**; full steps in `kernel\BruceFilter\README.md`.

1. Restore the WDK NuGet packages and build (no WDK install needed):
   ```
   cd kernel\BruceFilter
   nuget restore packages.config -PackagesDirectory packages
   .\build.ps1
   ```
   That compiles, runs the driver code analysis, checks the INF, builds the catalog and
   runs the policy tests, producing `x64\Release\BruceFilter.sys`.
2. Stage a signed lab package, copy it into a test VM (Secure Boot off), and run the lab there
   from an elevated Windows PowerShell (see `kernel\BruceFilter\lab\README.md`):
   ```
   .\lab\lab.ps1 prepare                 # on the build machine: x64\lab-package
   .\lab.ps1 testsigning                 # in the VM, then reboot
   .\lab.ps1 install
   .\lab.ps1 test                        # 55 scenarios and 2 unload checks through the loaded driver
   ```
3. Run the agent **as the service** (section 8): the driver's port admits LocalSystem only.
   It connects on startup, pushes the policy and logs what it guards and whom it trusts.
   Windows does not load the driver by itself after a restart: with `kernelBlocking` on, the
   service warns, keeps looking, and connects within five minutes of `fltmc load BruceFilter`.

> `"kernelBlocking": true` refuses a store to every program not trusted for it. Each
> store's owner is trusted when it is installed where only administrators can change it,
> so a program installed per user (Discord, Exodus, a per-user Chrome) is refused its own
> store unless you list it in `detection.kernelExemptStores`. Production loading (no test
> signing) requires attestation/EV signing + a Microsoft-assigned altitude.

---

## 10. Configuration (`bruce.config.json`)

Key settings:
- `response.mode` - `monitor` (default: detect and log, never act on its own) or
  `enforce` (run the response playbook). Anything else is treated as monitor.
  Reloads live. Enforce mode never suspends, firewalls or kills System, the agent
  itself, a protected (PPL) process such as the antivirus, the Windows processes the
  watchlist protects, or the programs on the safe-process lists; it logs the refusal
  instead. Run monitor mode first and read what it would have done.
- `response.safeProcessesPath` - the folder of safe-process lists (default
  `safe-processes`): programs containment leaves alone, such as WMI, Windows Search
  and VMware Tools, while detection still reports them. Add your backup or management
  agent by full path; see `safe-processes\README.md`. Read at startup.
- `response.allowPlaybookIsolation` - must be `true` before a playbook may isolate the
  host. Default `false`.
- `detection.warnThreshold` / `quarantineThreshold` - scoring cutoffs: the warn score and the
  contain score (the key keeps its old name; it has nothing to do with the quarantine vault).
- `detection.profile` - `"neutral"` (what a new install ships with) or `"aggressive"` (what a config
  without the setting gets, so an existing config keeps its behaviour): under neutral a program reading a
  folder named after itself is not flagged (rules use the `ownStore` field, which under both profiles is
  also true for a validly signed program reading the store that belongs where it is installed). The set-up screen fills
  the two cutoffs from the profile; the engine reads only this setting, live.
- `detection.autoKill` - `false` = a contain verdict suspends and you decide (recommended for
  beta); `true` ends the process instead. The playbook can still order an end by itself (section 0).
- `detection.memoryScanEngine` - `"builtin"` or `"yara"`.
- `detection.rulesPath` - where the JSON detection packs live (default `rules/detection`).
- `detection.enableScoreDecay` - lets a quiet process cool off so it cannot trip on
  weeks of accumulated low-value hits. Contained processes never decay.
- `detection.enableExtendedMonitors` - the DNS / AMSI / registry / process-access ETW
  sessions. Turn off if one of them misbehaves on your build; the agent keeps running.
- `detection.kernelBlocking` - enforce through the minifilter, if installed (section 9).
  Off by default. `detection.kernelExemptStores` leaves stores unguarded by name;
  `detection.kernelTrustedImages` lets more programs in, such as a backup agent.
- `allowlist.publishers` / `thumbprints` - the **trusted-publisher list**: programs signed by
  these get a score discount (e.g. your legitimate RMM tools); pin exact SHA-1 thumbprints for
  strongest trust. Signed by anyone else is signed, not trusted.
- `intel.feedPath` - drop hash/domain/IP/CIDR indicator files in here (see
  `intel/feeds/README.md`).
- `response.useEncryptedVault` - quarantine files into an AES-256-GCM vault instead of
  moving them somewhere they are still runnable.
- `response.isolationAllowlist` - **set this before you need `isolate`**: it is refused while
  the list is empty. Leave your own address out and you cut off your own remote session.
- `telemetry.format` - `native`, `ecs`, `ocsf` or `cef`. Pick the one your SIEM parses.
- `telemetry.syslog` / `webhook` - set `enabled` + endpoint to forward to a SIEM.
- `telemetry.saveSessions` (default `true`), `telemetry.sessionsPath` (default
  `%ProgramData%\BruceEDR\sessions`) and `telemetry.sessionsKept` (default `30`) - save each
  run when monitoring stops so it can be opened in the process map, file map and Insights.
- `api.control.enabled` - the localhost REST control plane. Off by default, and
  read-only unless you also set `allowActions`.
- `api.studio.allowedHosts` - API Studio sends nothing until a host is listed here.
- `api.studio.fileBodyRoot` - the only folder a request may read a file body from. Empty, the default, means no
  request can send a file: an imported collection can name any path, and BruceEDR runs with administrator rights.

Editing the file **hot-reloads** the detection posture, the trusted-publisher list, **detection rules and
indicator feeds** live (the console prints one line, such as `config reloaded: watchlist.entries changed; watchlist: 1 entry armed`).
Control API changes apply at once. A setting that is only read at the start, such as the scan engine or the telemetry format, is
named in that line as taking effect after a restart.

The file may hold `//` and `/* */` comments, trailing commas and keys of your own. **A save from the app** (Settings,
Watchlist, Allow, exceptions, Scout, set-up) changes only the values that changed: your comments, your own keys, the
order and the layout stay. A comment goes with its list entry when the entry is removed, or replaced by one for
another program. A mistyped value, such as `"mode": "enforse"`, refuses the save until you correct it; a mistyped name
is kept, and the app tells you that it has no effect. If the file cannot be changed that way, for example because a setting
is written twice, it is written anew without comments and unknown keys, and the app says so. If that would drop a mistyped
name, nothing is saved.

### 10b. Writing your own detections

Rules are JSON and need no rebuild. Copy one out of `rules\detection\`, edit it, and type
`reload` at the `bruce>` prompt. The schema, every field and operator, and the
contribution guide are in `rules\detection\README.md`. Test with a replay scenario rather
than with live malware; see `Replay\scenarios\README.md`.

### 10c. API Studio

```
bruce> surface              # what this machine has actually been connecting to
bruce> api surface          # turn that into an inspectable collection
bruce> api send 1           # send it and grade the response
bruce> api help             # everything else
```

It refuses to send anywhere until you allowlist a host in `api.studio.allowedHosts`, and until you set
`allowMutatingMethods` it sends only verbs that read (GET, HEAD, OPTIONS, TRACE, PROPFIND, REPORT, SEARCH). POST, PUT, PATCH,
DELETE and every other verb are refused. That is deliberate.

A redirect from a public host to this PC or to an internal address is refused, also when both are on the allowlist.

`api import <file>` reads a Postman collection or environment, OpenAPI, Swagger or HAR file. A value you set with
`api env set`, or loaded from an environment, is kept when a later collection brings its own or an empty one. The console masks
values with secret names, also in addresses. An export leaves a request as comments when the tool reading it would otherwise
read a local file or send a second request.

Requests go through the proxy Windows is set to use. A target that resolves on this PC only to internal, link-local or
metadata addresses is refused there too; a name this PC cannot look up is left to the proxy.

---

## 11. Telemetry & audit

- `incidents.jsonl` - one JSON line per WARN/QUARANTINE/ACTION event. Only SYSTEM and administrators can
  read this file and `audit.log`. A run ends with a
  `shutdown complete.` line; work BruceEDR stopped before it finished or confirmed (containment
  still waiting, an action still queued, events the Forwarder had not been handed) gets one WARN
  line each just before it, with the trigger `unconfirmed at shutdown`.
- `audit.log` - the same events in a **keyed (HMAC-SHA256) hash chain** with a sibling
  head-anchor (`audit.log.anchor`) and key (`audit.log.key`). Run `audit` in the console
  (or `AuditLogSink.Verify`) to detect alteration, reordering, interior deletion, tail
  truncation, and emptying. `COULD NOT BE CHECKED` means that the log could not be read, not that it was changed.
  - **A lost or damaged anchor** (a power cut can leave one) keeps the check at `TAMPERED/BROKEN`, also after a restart,
    because deleting the anchor is how records cut from the end are hidden. When you know why it is gone, run
    `BruceEDR.exe --audit-ack` from an administrator prompt, with the service running or stopped. It shows what the check
    found, asks, anchors the log again at its last record and writes that into the log. It repairs nothing else: a changed
    or missing record stays reported.
  - **Honest scope:** the key lives on disk next to the log. This defeats an attacker who
    has only a copy of the log, or who cannot read the key; BruceEDR makes the log and the key
    readable for SYSTEM and administrators only. It does *not* defeat a same-privilege attacker who
    can read the key (BruceEDR runs elevated, so a same-integrity RAT can re-forge the
    chain). For proof against an equal-privilege adversary, forward every event off-box to
    an append-only SIEM (enable the `syslog`/`webhook` sinks) and reconcile against that
    remote head: the local chain is evidence, not a guarantee, once the host is owned.
- Sending events to Splunk, Elastic, Microsoft Sentinel, Wazuh or a plain syslog server is
  walked through in [`docs/SIEM.md`](docs/SIEM.md); check the result with
  `BruceEDR.exe --test-outputs` (section 4d).

---

## 12. Troubleshooting

| Symptom | Fix |
|---------|-----|
| Not sure what is wrong, or whether the PC is ready | `BruceEDR.exe --doctor` from an administrator prompt (section 4c). It changes nothing and prints a fix beside each finding. |
| Events do not arrive in the SIEM | `BruceEDR.exe --test-outputs` (section 4d) sends one marked test event to every output that is on and says what each answered. `--doctor` says whether the webhook's secret can be read. |
| The antivirus and BruceEDR seem to get in each other's way | `BruceEDR.exe --security-products` shows what BruceEDR sees and which vendors containment leaves alone; `docs/AV_COEXISTENCE.md` lists the exclusions you may add yourself. BruceEDR never adds one. |
| An incident says the antivirus scan was not done | `BruceEDR.exe --scan <file>` prints why each scanner did or did not answer (section 4d); `docs/AV_SCANNING.md` says what each one needs. |
| App prints `Run as Administrator` and exits | Launch from an elevated terminal (section 5, Option A). |
| `BruceEDR did not start: config ... is not admin-only` | The config file, or a folder above it, can be changed by a standard user. Run BruceEDR from a folder only administrators can change (section 5), or use the MSI. |
| `BruceEDR did not start: its config file could not be read` | `bruce.config.json` has a mistake in it. The message names the line and the reason; fix it, then run `BruceEDR.exe --selftest`. |
| Double-clicking `BruceEDR.exe` opened the desktop app, not a console | By design since 3.2.0. The console agent needs `--console` (section 5). |
| Nothing was suspended during the simulation | Monitor mode (the default) only reports. Look for `monitor mode, nothing done` in the log; switch to enforce to test containment. |
| An app lost network access after a containment | BruceEDR's outbound blocks persist after it exits. Stop monitoring, then run `BruceEDR.exe --cleanup` as Administrator, or **Settings > Clean up** in the app. |
| A program stayed frozen after BruceEDR stopped | A process BruceEDR suspended stays suspended when the agent exits. Stop BruceEDR, then run `BruceEDR.exe --cleanup` as Administrator: it resumes every process BruceEDR itself suspended. |
| Falls back to `WMI(process)` only | You're not elevated, or ETW is blocked; file/network correlation is limited until ETW works. |
| Build error about platform / `AnyCPU` | Set the VS platform dropdown to **x64**. |
| NuGet restore fails | Check the VM's internet/proxy; retry **Restore NuGet Packages**. |
| `--install` says it needs a self-contained exe | You ran it from a framework-dependent build; publish self-contained first (section 8). |
| YARA build errors | Only happens with `-p:EnableYara=true`; the default build doesn't reference dnYara. |
| Nothing detects during the sim | Confirm the agent started ETW (not WMI) and that you ran the sim **after** the agent. |
| GUI shows a red banner, a warning dialog, or won't start | It logs to `%LOCALAPPDATA%\BruceEDR\gui.log`; open that for the exact error. The banner usually means "not running as Administrator." |
| `rules: '...' not found; running with builtin detections only` | The `rules/detection` folder didn't reach the output directory. Rebuild, or point `detection.rulesPath` at an absolute path. |
| The **API surface** tab is empty | It needs the DNS/network ETW monitors, which need elevation, plus some actual traffic. Check `stats` shows `DNS` among the active monitors. |
| `api send` says *blocked by API safety policy* | By design. Add the host to `api.studio.allowedHosts`, and set `allowMutatingMethods` if you need a non-GET. |
| A monitor is missing from `stats` | Each extended ETW monitor degrades independently: the startup log says which one failed and why. The agent is still detecting on everything else. |
| `--selftest` fails after editing a rule | It prints the exact validation error and which scenario expectation went unmet. That is the intended feedback loop. |

---

## 13. Honest status

This is a **hardened prototype plus real integration layers**, audited by review
but not yet run through a full security review or tested against live malware.
Two capabilities are intentionally not shippable here because they're gated behind
Microsoft programs: **PPL/ELAM tamper protection** and **production driver
signing**. See `README.md` -> "Security model & honest limitations".

The verification script checks that the solution builds and runs 8,202 tests.
The release check loaded 80 pack rules and three Sigma rules. All 32 replay scenarios met their
expectations, including the benign one that must produce no verdicts at all.

What is **not** verified: the four extended ETW monitors (registry, DNS, AMSI,
process-access) have not been soak-tested against a live fleet; host isolation and triage
collection have been unit-tested at the command-construction level but not exercised
end-to-end on a production box; and nothing here has been run against real malware.
Treat the detection content as a starting point to tune, not as a finished ruleset.
