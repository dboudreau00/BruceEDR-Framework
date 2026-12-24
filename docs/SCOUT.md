# Scout: exact-name tripwires

Scout is a small program, `BruceEDR.Scout.exe`, that watches every process start for program names you
list, such as `mimikatz.exe`, and runs a schedule of steps when one appears: tell the SIEM, freeze
the program, collect evidence, end it, block it from starting again, cut the network, lock USB
storage, and more, top to bottom like blocks in a calendar. It has its own switch, separate from
`response.mode`, so the rest of BruceEDR can stay in **monitor** mode (it only reports) while a
Scout rule you **armed** still acts.

Read this page twice before you arm anything. Every step is logged and most of them can be undone,
but some act on the whole machine, and one (`RunCommand`) runs your own script with the agent's full
rights.

## What it is, and what it cannot catch

- **Exact names only.** The program's file name (`mimikatz.exe`), compared whole and without case.
  No paths, no wildcards, no parts of names. A rule may hold up to 200 names.
- **It does not catch** a renamed copy of a tool, anything that starts under another name, code
  that never touches disk (fileless or injected into another process), or a tool run inside another
  program (a script host, `rundll32.exe`). A name is easy to change. Scout is a tripwire for the
  careless and for well-known tools, not a detection engine; the scored detections and the
  watchlist do that work.
- **It is not prevention.** Windows tells the agent about a new process about a second after it
  starts. A tool that does its work in under a second can finish before Scout sees it. Scout
  answers a start; the `BlockImage` step is what stops the *next* start of that name.
- **It is a companion program.** Scout is not part of the core agent any more (see
  `docs/COMPANIONS.md`). It is `BruceEDR.Scout.exe`, installed as the optional **Scout** feature of the
  installer and run as the Windows service `BruceEDRScout` (or with `BruceEDR.Scout.exe --console` in
  an elevated window). It starts the program-start watcher of its own (an event tracing session named
  `BruceEDR-Scout`, with WMI as the fallback), so a core that is stopped, busy or in monitor mode does
  not stop it, and it does not need the core to run. Only the **service** runs when nobody is signed
  in: install it to keep Scout watching. When it is not running, the Scout tab says **Scout is NOT
  watching**.
- **Some steps need the core engine.** Suspend, end, triage, memory dump, the firewall block, the
  vault and host isolation must stay consistent with the core's records (its recovery ledger, its
  encrypted vault, the firewall rules `--cleanup` removes), so Scout asks the core to do them through
  its local pipe. While the core is stopped, those steps report **needs the core engine** and the rest of
  the schedule goes on. Everything else (cutting the network, locking USB storage, blocking a program,
  power off, DNS, messages, sessions, your own command, the lockdown and the unlock) runs inside the
  Scout program.
- **Anyone can set it off.** Any user can rename `notepad.exe` to `mimikatz.exe` and start it. Every
  step must be safe to run at a moment someone else chooses. The cooldown and the hourly cap below
  bound how often.

## Modes

Each rule has a mode, and `scout.mode` caps every rule. A rule runs at the lower of the two:

| `scout.mode` \ rule | off | dryrun | armed |
| --- | --- | --- | --- |
| off | nothing (not matched at all) | nothing | nothing |
| dryrun | nothing | dry run | dry run |
| armed | nothing | dry run | **real** |

- **off**: ignored.
- **dryrun**: a match is logged with the exact steps that **would** run. Nothing runs, nothing is
  opened. A rule without a mode is a dry run.
- **armed**: the steps run for real.

The shipped config has `"scout": { "mode": "off" }`. A word that is not a mode is an error that
falls back to the safe word (`off` for `scout.mode`, `dryrun` for a rule) and says so. A number out of
range or an unknown word in any other field of a rule keeps that rule from loading, so it does not fire
at all, not even as a dry run; the log, the status and the Scout tab name the rule and the field. All
this is for the moment Scout starts: while it runs, a changed file with such an error in it is refused
as a whole, and Scout keeps the settings it has.

**Monitor mode does not switch Scout off.** `response.mode: "monitor"` stops the detection engine
from acting; it says nothing about Scout. Both are shown on the status bar, and the app says
"Monitor only: detections are logged. Scout rules you armed still act."

An armed rule still runs as a dry run, with an error event and a line in the Scout status, when:

- it holds a step only an unlock can undo (`BlockImage`, `IsolateHost`, `NetworkCut`, `UsbLock`,
  `RequireUnlock`) and **no unlock password is set**; or
- Scout's private folder (`%ProgramData%\BruceEDR\scout`) cannot be trusted (for example a standard
  user created it first), so nothing reversible could be recorded before it is changed.

## Switches that limit what Scout may do

| Setting | Default | What it does |
| --- | --- | --- |
| `scout.mode` | `off` | Caps every rule (table above). |
| `scout.allowHostActions` | `false` | Steps that act on the whole machine or on people (the "host" column below) also need this. Without it they are skipped, the skip is logged, and the rest of the schedule runs. |
| `scout.allowCustomCommands` | `false` | `RunCommand` also needs this, and a typed acknowledgement (below). |
| `scout.cooldownSeconds` | `60` | After a rule fires, a new match of the same rule within this many seconds runs **only** the steps that act on the matched process (a second copy of the tool is still frozen and ended); its machine-wide, `Log`, `Notify`, `MessageUser` and `FlushDns` steps are skipped with "cooldown". One storm is one machine-wide sequence. A dry run starts no cooldown for a real run, so a rule you arm right after trying it acts in full. 0 to 86400. |
| `scout.maxHostActionRunsPerHour` | `3` | At most this many runs with a machine-wide step in any 60 minutes. Beyond it a run's machine-wide steps only show what they would do, its process steps still run, the run says "downgraded", and an error event is raised. The count is rebuilt from the run history at start, so a restart does not reset it; a run dated in the future (the clock was wrong) counts as just now. 1 to 20. |
| `scout.loadStarterRules` | `false` | Also load `scout\starter-rules.json` beside `BruceEDR.exe`: example rules for tools whose only use is attack, every one a dry run. A starter rule whose id clashes with one of yours is skipped (yours wins). |

The cooldown, the 60 minutes and the waits of a schedule are measured with a counter that is not the PC's
clock: setting the clock, either way, neither ends them early nor makes them longer.

Matches wait in a queue of 16; at most 4 runs execute at once. A match that finds the queue full is
dropped, and one error event a minute says how many were.

## The schedule

A rule's `steps` are blocks, each `{ "id", "action", "afterSeconds", "stopOnFailure"?, ...arguments }`.
`afterSeconds` (0 to 3600) is the **earliest** start, counted from the match. Steps run in order of
`afterSeconds`, ties top first, and **never overlap**: a step starts at its time or when the step
before it ends, whichever is later, and its result says how late it started. One slow step (a large
memory dump, a command) delays the rest of its own run, never another rule's first step. Two steps
that change the whole machine never run at the same moment; a command is not one of those.

A failed step is logged and the next one runs, unless the step says `"stopOnFailure": true`: then
the rest are cancelled with "an earlier step failed". At most 20 steps per rule.

A config reload that turns a rule off, removes it, lowers it to a dry run, or lowers `scout.mode`
cancels every step of it that has not begun, also of a match that still waits for one of the 4 places.
Raising it again does not bring them back. A reload that turns off `allowHostActions` or `allowCustomCommands` turns
waiting steps of that kind into skips. Stopping the Scout service cancels every waiting step. What a
lockdown already changed stays changed.

Unlocking a lockdown calls off every machine-wide step (`RequireUnlock` too) that the runs which made
it still have waiting: they are cancelled with "the lockdown was unlocked" when their time comes. The
other steps (`Log`, `Notify`, `LockSession`, the ones on the matched process) still run.

The validator warns about an order that cannot work: `CollectTriage` or `MemoryDump` after `Kill`
(nothing left to read), `QuarantineImage` with no `Kill` before it (a running program's file cannot
be moved), any step after `PowerOff`, a step after `LogOffUser` when the engine runs in the desktop
app (no longer possible: the engine is never in the app), a `FlushDns` without `recordCache` before `CollectTriage`, and a `MemoryDump` without a
`Suspend` before it.

## Every action

"Host" means it acts on the whole machine or on people: it needs `scout.allowHostActions` and
counts against the hourly cap. "Unlock" means the change is recorded before it is made and
**unlock reverses it**.

| Action | Arguments | What it does | Host | Unlock reverses it |
| --- | --- | --- | --- | --- |
| `Log` | `message` | Writes an event. A rule of only this is a pure alert. | no | nothing to undo |
| `Notify` | | An escalation event every sink forwards (webhook, syslog, SIEM). Off-box delivery fails while the network is cut. | no | nothing to undo |
| `MessageUser` | `message`, `sessions` | A message box on the desktop of signed-in users: your message and the rule that matched. | no | nothing to undo |
| `FlushDns` | `recordCache` | Empties the Windows DNS cache, optionally writing the cached names into the event first (those names are the machine's recent browsing, so it is off by default). Browsers keep their own caches. | no | nothing to undo |
| `Suspend` | | Freezes the matched process. | no | no (Release in the dashboard) |
| `CollectTriage` | | The forensic package of the matched process (the zip holds command lines and paths). | no | nothing to undo |
| `MemoryDump` | `maxMegabytes` (16 to 512, default 256) | A full memory dump of the matched process into the encrypted vault. `maxMegabytes` is the most private memory the process may hold. Refused above it, when the whole dump (mapped files and program images included) would be larger than 512 MB, or when the disk is short. The dump holds every secret the process held: events carry only its vault id, size and SHA-256. The dumps of the last 5 runs are kept, in the vault or, with the vault off, as files. | no | nothing to undo |
| `FirewallBlock` | | Blocks the matched program's outbound traffic (that path only; open connections may persist). | no | no (Release in the dashboard, `--cleanup`) |
| `Kill` | | Ends the matched process and its children. Destroys in-memory evidence. | no | no |
| `QuarantineImage` | | Moves the matched program's file into the vault once it has exited (needs a `Kill` before it). Refused for Windows files and files signed by a publisher you trust. | no | no (`vault restore`) |
| `LockSession` | `sessions` (default `owner`) | Disconnects the session to the sign-in screen; its programs keep running. | no | no (the user signs in) |
| `LogOffUser` | `sessions` (default `owner`) | Logs the session off: its programs end, unsaved work is lost. | **yes** | no |
| `BlockImage` | | Stops every future start of the rule's names, through an Image File Execution Options `Debugger` value pointing at a file that does not exist. Refuses to overwrite an existing value, and is refused for Windows tools the machine needs. Does not end running copies or stop a renamed copy. | **yes** | **yes** |
| `IsolateHost` | | BruceEDR's firewall isolation, keeping `response.isolationAllowlist` reachable. Fails when that list is empty. Usually better than `NetworkCut`: it covers adapters plugged in later. Unlock restores the Windows default firewall policy (block in, allow out), not a custom one. | **yes** | **yes** |
| `NetworkCut` | `adapters` | Disables the enabled hardware network adapters (Ethernet, Wi-Fi, mobile broadband), each recorded by its GUID; or exactly the ones named. Leaves adapters Windows does not report as hardware (most virtual and VPN adapters) alone unless named; a driver that reports itself as hardware, such as the Microsoft KM-TEST Loopback adapter, is cut too. While the adapters are off, the Scout tab's adapter picker lists them only after Reload from disk. An adapter plugged in later is not covered. | **yes** | **yes** |
| `UsbLock` | `denyRemovableStorage`, `includeConnected` | Stops USB mass-storage drivers (`USBSTOR`, `UASPStor`) from loading, optionally disables storage already plugged in and denies removable storage by policy, and while the lockdown holds disables any USB stick plugged in. **Never touches a keyboard, mouse or any input device**, so it does not stop a BadUSB or Rubber Ducky (they are keyboards). Refused when Windows itself runs from a USB disk. Not covered: SD readers on PCIe, Thunderbolt or NVMe enclosures, MTP transfers without `denyRemovableStorage`. | **yes** | **yes** |
| `RunCommand` | `command`, `arguments`, `timeoutSeconds` | Runs your program or script with the agent's own rights. Read the next section first. | **yes** | no |
| `PowerOff` | `allowOnPhysicalHost`, `immediate` | A forced shutdown and power-off (`InitiateShutdownW`), on a virtual machine only unless `allowOnPhysicalHost`. Unsaved work and memory evidence are lost (dump and triage first). | **yes** | no |
| `RequireUnlock` | | Puts the machine in LOCKDOWN even if nothing reversible ran. Use it last to make "until a password is entered" explicit. | no | **yes** (it is the lockdown) |

A step that acts on the matched process checks, on an open handle, that the process is still the
one that matched (its start time and name), and is refused for protected Windows processes and for
BruceEDR itself. A rule that watches a protected Windows name or BruceEDR's own may only hold `Log`,
`Notify` and `MessageUser`.

### PowerOff and its guards

- Only on a virtual machine, unless the step sets `allowOnPhysicalHost`. The check is strict and
  fails closed: a physical PC running Hyper-V, VBS, Credential Guard or WSL 2 reports a hypervisor
  too, so Scout also requires that this is not the Hyper-V root partition and that the firmware
  names a virtual machine. Any disagreement counts as physical.
- **Never** for a process that was already running (an armed rule, an agent start, a reload), and
  never in the first 10 minutes after Windows starts, so a tripwire that fires at every boot cannot
  become a shutdown loop.
- **Override (owner decision 1a).** A rule's `powerOffOnRunningMatch: true` lets its PowerOff run
  for a process that was already running and lifts the 10-minute guard for that rule. A step's
  `immediate: true` powers off through `NtShutdownSystem`, which tells no program first (the closest
  a machine can come to pulling its own plug). Both need a recorded four-part acknowledgement: tick
  each consequence on the Scout tab, or run `BruceEDR.exe --scout-ack-poweroff` as an administrator.
  Without it the loader reports an error, the rule runs as if the switch were off, and `immediate`
  falls back to the forced request. While any rule has it on, every start says so in the log.
- **Boot loop breaker (owner decision 1b).** Scout records every power-off it causes, before it asks
  Windows, with the minutes since boot. A rule's `bootLoopLimit` (1 to 10, default 2) counts the
  boots in a row on which that rule powered the machine off within 10 minutes of boot. When the
  count reaches the limit, the next boot runs that rule's PowerOff as a dry run (its other steps
  still act), raises an error event and a red banner ("Scout held back power-off for <rule>"), and
  keeps holding it back until you re-arm it on the Scout tab or with
  `BruceEDR.exe --scout-rearm <rule>`. A boot on which the rule did not power off resets the count.
  Boots are told apart by what Windows says about the boot itself and not by the time of day, so a clock
  that is wrong at every start does not switch the breaker off. It decides before Scout looks at the
  first program.

## RunCommand: your own program, with the agent's rights

This is the warning the desktop app, the config loader, `--selftest` and the console all show, word
for word, whenever `scout.allowCustomCommands` is on:

> Custom commands are ON. A RunCommand step runs a program or script you choose with this agent's full rights: as SYSTEM under the Scout service, or as an elevated administrator when Scout runs in a console. That is unrestricted console access to this machine. Anyone who can edit bruce.config.json, the scout\commands folder or a script a rule names can make BruceEDR run anything as SYSTEM, and anyone who can start a program with a name your rules watch can make your command run whenever they choose. BruceEDR checks that only administrators can change those files and records every run in the audit log, but it cannot tell a good script from a bad one. Use it only on a machine you own, keep the scripts short and reviewed, and turn it off when you no longer need it.

**Which account.** Under the Scout service a command runs as `SYSTEM` in session 0, with every privilege
SYSTEM holds, no desktop, no user profile, and the computer's account on the network. Under
`BruceEDR.Scout.exe --console` it runs as that administrator's elevated token, with their profile and
network credentials, in their session. The desktop app never runs a command.

**Three switches, checked again at every run:** `scout.allowCustomCommands`, `scout.allowHostActions`,
and the typed acknowledgement (the Scout tab's modal, or `BruceEDR.exe --scout-ack-commands`, where
you type `RUN AS SYSTEM`). The acknowledgement is consent, not security: an administrator can write
its file. Its job is that nobody turns this on without reading the words. Switched on in the file
without it, every RunCommand step is skipped and an error says so.

**Where commands may live.** A bare file name means `scout\commands\<name>` in the install folder
(the installer creates it empty; a source build's `bin` folder is usually writable by your own
account, so RunCommand refuses there, which is the check working). Or a full path on a local fixed
drive (not a network, mapped or removable drive, not a device path, no alternate data stream).
Only `.exe`, `.cmd`, `.bat` and `.ps1`. No link on the path, and only SYSTEM, Administrators or
TrustedInstaller may be able to change the file or the folders above it.

**How it starts.** Never through a shell string: `command` is a file and `arguments` are fixed
strings from the config. A `.cmd` or `.bat` runs through `System32\cmd.exe /d` (no AutoRun), and its
arguments may hold only letters, digits, spaces and `. _ : \ / = , + -`. A `.ps1` runs through
Windows PowerShell with `-NoProfile`. The process starts suspended, in a job that ends it and
everything it started on timeout (`timeoutSeconds`, 1 to 600, default 30), on cancel, or if the
agent dies; it inherits no handle of the agent's and gets a fresh environment. The file is held open
read-only for the whole run, so it cannot be swapped. Its output is drained, cut to the first and
last 2000 characters, cleaned of control characters and secrets that look like secrets, and put in
the step's result. Exit code 0 is done; anything else is failed.

**What the command learns about the match:** only environment variables, never its command line:
`BRUCE_SCOUT_RUN_ID`, `BRUCE_SCOUT_RULE_ID`, `BRUCE_SCOUT_STEP_ID`, `BRUCE_SCOUT_PROCESS_NAME`
(the name in your rule), `BRUCE_SCOUT_PID`, `BRUCE_SCOUT_PROCESS_START_UTC`, `BRUCE_SCOUT_IMAGE_PATH`,
`BRUCE_SCOUT_PARENT_PID`, `BRUCE_SCOUT_SESSION_ID`, `BRUCE_SCOUT_LOCKDOWN`. The matched program's
path is chosen by whoever started it and can hold `&`, `%`, `(`, `)`, `;` and quotes. Treat every
value as data. The pid can belong to another process by the time your script reads it; compare the
start time if it matters.

Safe in PowerShell (the value is only ever a value):

```powershell
$image = $env:BRUCE_SCOUT_IMAGE_PATH
if (Test-Path -LiteralPath $image) {
    Get-FileHash -LiteralPath $image -Algorithm SHA256 | Out-File -FilePath "C:\ScoutEvidence\hashes.txt" -Append
}
# Never: Invoke-Expression "Get-Item $image"   (that runs the path as code)
```

Safe in a batch file (delayed expansion, always quoted):

```bat
@echo off
setlocal EnableDelayedExpansion
echo Scout matched "!BRUCE_SCOUT_IMAGE_PATH!" >> "C:\ScoutEvidence\matches.txt"
rem Never: echo %BRUCE_SCOUT_IMAGE_PATH%   (an & in the path runs a second command)
```

**Audit.** `Scout command starting` (the file, its SHA-256, owner, size and time, the account, the
arguments), then `Scout command finished` (exit code, duration, processes in the job, output) or
`Scout command refused` (which check failed). They reach the audit log, the event feed and the SIEM.

**The risks, plainly:**

1. Whoever can write `bruce.config.json`, the `scout\commands` folder, or a script a rule names, can
   run code as SYSTEM. The checks hold that to administrators; they do not protect you from one.
2. The trigger is a name any user can produce. Every command must be safe to run at any moment.
3. An intruder who becomes an administrator once can plant a RunCommand rule as a backdoor inside
   the security tool. The start-up warning, the red **CUSTOM COMMANDS** chip and the audit events are
   what make that visible: if you did not turn custom commands on and you see the chip, you have
   found an intrusion.
4. A script that treats the `BRUCE_SCOUT_*` values as code hands the author of the matched program
   code execution as SYSTEM.
5. Output can carry secrets the script printed; redaction catches known shapes, not all. Keep
   scripts quiet.

## Lockdown and unlock

Every reversible change (the "Unlock reverses it" column) is written to
`%ProgramData%\BruceEDR\scout\state.json` **before** it is made, and marked applied after. If the
record cannot be written, the change is not made. A step that reports a failure although the change is
in force, or that got no answer from the core in time, stays recorded, so unlock undoes it. The machine then shows **LOCKDOWN** on every
screen, with the list of changes, until it is unlocked. The state survives a reboot (the changes
themselves persist in Windows).

**A change undone by hand is put back (owner decision 2).** Scout checks every 30 seconds, and when
Windows reports an adapter or a disk change, that each change is still in force. One that is not is
re-applied, as an ACTION event, and the lockdown banner says what was undone and how often Scout put
it back this hour ("network adapter 'Ethernet0' was re-enabled by hand; Scout re-applied it 2
times"). At most 5 times per item per hour: after that Scout stops
re-applying that item, raises an error and a banner ("lockdown keeps being undone: Scout stopped
re-applying <item>"), and keeps reporting it as drifted. A new lockdown starts with a clean count. It
never re-applies during or after an unlock. Host isolation counts as in force only while Windows Firewall
is on and blocks outbound traffic by default in every profile. A USB device that was in use when
`UsbLock` disabled it works until the next restart; the banner says so, and that is not counted as undone by hand.

**Unlock is a password.** Set it once with `BruceEDR.exe --scout-set-password` (at a prompt, never
on the command line) or on the Scout tab; at least 12 characters; replacing it needs the current
one. Unlock on the Scout tab, in the console with `scout unlock`, or with
`BruceEDR.exe --scout-unlock` (which runs `BruceEDR.Scout.exe --scout-unlock`) from an elevated
console. Unlock does **not** need the Scout engine, the core or the network: it works with the Scout
service stopped or crashed, and with the core stopped (the firewall isolation is then released by the
Scout program itself). It does need the program `BruceEDR.Scout.exe` to be installed, because the
code that puts the PC back lives there; if you removed the Scout feature while a lockdown was in
force, add it again, or follow the manual recovery below. Wrong attempts wait longer
each time (1 s, 2 s, 4 s, up to 5 minutes), and the count survives a new console. A right password
undoes the changes last first, USB devices at the end, each on its own; any that fail stay listed as "unlock could not undo
it" and the result says "partly unlocked". Unlock never comes through the control API.

> The unlock password stops a person from undoing a lockdown by accident or without being told why. It is not a barrier against an administrator or malware running as one, who can re-enable an adapter or USB storage by hand.

Password now; a passkey or YubiKey as a second factor is planned. A YubiKey is an input device, which
`UsbLock` never touches.

### Undoing a lockdown without the password

The owner of the machine must always be able to get it back. From an elevated prompt, stop Scout
first so it does not put the changes back, then undo each kind the lockdown lists:

```powershell
Stop-Service BruceEDRScout
# Network adapters NetworkCut disabled (the lockdown lists their names):
Enable-NetAdapter -Name "Ethernet0" -Confirm:$false
# or: netsh interface set interface name="Ethernet0" admin=enabled
# USB storage drivers UsbLock stopped (3 is Windows' usual value):
reg add HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR /v Start /t REG_DWORD /d 3 /f
reg add HKLM\SYSTEM\CurrentControlSet\Services\UASPStor /v Start /t REG_DWORD /d 3 /f
# A USB storage device UsbLock disabled (the lockdown lists its instance id):
pnputil /enable-device "USBSTOR\DISK&VEN_EXAMPLE\0001"
# The removable-storage policy values (delete Deny_Read and Deny_Write under each class key):
reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" /v Deny_Read /f
# A program BlockImage blocked (delete only the Debugger value, in both registry views):
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mimikatz.exe" /v Debugger /f /reg:64
reg delete "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mimikatz.exe" /v Debugger /f /reg:32
```

`--cleanup` refuses while an engine runs, so stop the watchdog and then the core: `schtasks /End /TN BruceEDRWatchdog`, then
`sc stop BruceEDR`. It also resumes every program BruceEDR suspended and removes its other firewall blocks, so end a dangerous one
first. Then lift isolation with `BruceEDR.exe --cleanup` (it removes the isolation BruceEDR applied), delete
`state.json`, `unlock.key` and `unlock.attempts` in `%ProgramData%\BruceEDR\scout` as an administrator, and start the
Scout service again (`Start-Service BruceEDRScout`). Stopping the service yourself is not a failure, so
Windows does not restart it behind your back; a crash is, and Windows restarts it after 5 seconds.

### When a rule powers off at every boot

If a PowerOff rule (with the override on) catches a program that starts with Windows, the machine
can power off soon after every boot until the boot loop breaker holds it back. To stop it sooner:

1. Start Windows in **Safe Mode** (hold Shift while choosing Restart, then Troubleshoot, Advanced
   options, Startup Settings). The BruceEDR services do not run there.
2. From an elevated prompt, disable the Scout service, so it does not start at the next normal boot:

   ```powershell
   sc.exe config BruceEDRScout start= disabled
   ```

   That is enough: Scout has no watchdog task, and Windows does not start a disabled service.

3. Edit `bruce.config.json` (in the install folder) and set that rule's `mode` to `dryrun`, or
   `scout.mode` to `off`. Restart normally, then set the service back with
   `sc.exe config BruceEDRScout start= delayed-auto`.

Uninstalling BruceEDR in Safe Mode fails: the Windows Installer service does not run there. Disable
the Scout service instead, as above.

If Safe Mode cannot be reached, edit the config from another system: boot a Windows installer or
recovery USB, open a command prompt (Shift+F10), and either edit `bruce.config.json` on the system
drive with `notepad`, or turn the Scout service off in the offline registry:

```bat
reg load HKLM\OfflineSystem D:\Windows\System32\config\SYSTEM
reg add "HKLM\OfflineSystem\ControlSet001\Services\BruceEDRScout" /v Start /t REG_DWORD /d 4 /f
reg unload HKLM\OfflineSystem
```

(The Windows drive letter can differ in recovery; `dir D:\Windows` finds it.) A BitLocker drive
asks for its recovery key before you can do either: keep the key where you can reach it.

## Worked example

A rule for credential dumpers, in the recommended order: tell the SIEM, freeze, take evidence while
the process is frozen, block its traffic, end it, vault its file, stop the name from starting again,
then isolate the machine, tell the user, and require the password. It ships as a dry run.

```json
"scout": {
  "mode": "dryrun",
  "allowHostActions": true,
  "allowCustomCommands": false,
  "cooldownSeconds": 60,
  "maxHostActionRunsPerHour": 3,
  "loadStarterRules": false,
  "rules": [
    {
      "id": "known-credential-dumpers",
      "note": "Programs whose only purpose is stealing credentials",
      "mode": "dryrun",
      "names": ["mimikatz.exe", "lazagne.exe"],
      "steps": [
        { "id": "s1", "action": "Notify", "afterSeconds": 0 },
        { "id": "s2", "action": "Suspend", "afterSeconds": 0 },
        { "id": "s3", "action": "CollectTriage", "afterSeconds": 0 },
        { "id": "s4", "action": "MemoryDump", "afterSeconds": 0, "maxMegabytes": 256 },
        { "id": "s5", "action": "FirewallBlock", "afterSeconds": 0 },
        { "id": "s6", "action": "Kill", "afterSeconds": 0 },
        { "id": "s7", "action": "QuarantineImage", "afterSeconds": 0 },
        { "id": "s8", "action": "BlockImage", "afterSeconds": 0 },
        { "id": "s9", "action": "IsolateHost", "afterSeconds": 5 },
        { "id": "s10", "action": "MessageUser", "afterSeconds": 5, "message": "This PC was isolated by BruceEDR Scout. Call IT." },
        { "id": "s11", "action": "RequireUnlock", "afterSeconds": 5 }
      ]
    },
    {
      "id": "remote-tool-alert",
      "note": "A pure alert: someone started a remote-control tool we do not use",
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

Before arming it: set `response.isolationAllowlist` to the addresses you need to manage the machine
(else `IsolateHost` fails), set an unlock password, run `BruceEDR.exe --scout-test known-credential-dumpers`
to see the steps and their times (it executes nothing and needs no administrator), and only then
change both modes to `armed`.

A `RunCommand` step, once custom commands are on and acknowledged, looks like this. The script
`collect-extra.ps1` lives in `scout\commands`:

```json
{ "id": "s12", "action": "RunCommand", "afterSeconds": 10, "command": "collect-extra.ps1", "arguments": ["-Quick"], "timeoutSeconds": 60 }
```

## Commands

Every command exists under both names, `BruceEDR.exe --scout-...` and `BruceEDR.Scout.exe --scout-...`,
with the same exit codes. The ones that only read or write Scout's own files (the dry run, the password,
the acknowledgements and the re-arm) run in whichever program you start, with the same code, so they work
with no Scout companion installed. The unlock changes the PC, so `BruceEDR.exe --scout-unlock` runs
`BruceEDR.Scout.exe --scout-unlock` on the same console and returns its exit code; with the program
missing it says which installer feature to add and returns 2.

| Command | What it does |
| --- | --- |
| `BruceEDR.exe --scout-test <rule-id or name>` | A dry run: the steps, in order, with their earliest start, and what each would do (`would run for real` when armed, `dry run: nothing is done` in a dry run). When the rule would not run at all (Scout off, the rule off, or a rule with an error that does not load) it says why first and lists each step as `Skipped` with what it is for. Executes nothing, needs no administrator. Exit code 2 for an unknown rule or a name no rule watches. |
| `BruceEDR.exe --scout-set-password` | Sets or replaces the unlock password at a prompt. Administrator. |
| `BruceEDR.exe --scout-unlock` | Lists the lockdown and lifts it with the password, with the Scout service stopped or running and with the core stopped or running. Administrator. |
| `BruceEDR.exe --scout-ack-commands` | Shows the custom commands warning and records that you typed `RUN AS SYSTEM`. Administrator. |
| `BruceEDR.exe --scout-ack-poweroff` | Shows the four PowerOff override consequences one at a time and records your yes to each. Administrator. |
| `BruceEDR.exe --scout-rearm <rule-id>` | Lifts the boot loop breaker's hold on a rule's PowerOff. Administrator. |
| console `scout status`, `scout test <name>`, `scout history`, `scout unlock` | The same, inside `BruceEDR.exe --console`. |

`BruceEDR.Scout.exe --doctor` checks that this PC is ready for Scout (config, Scout's folder, the lockdown record, the core's door) and starts nothing.
The control API's `/api/v1/status` carries Scout's state, read from the status file the Scout program writes, and `/api/v1/scout/test?name=<name>` dry-runs
every rule that watches a name. The control API can never arm, edit, acknowledge or unlock anything.

## Not in this version

A passkey or YubiKey to unlock; matching by hash, path, signer or command line; wildcard names;
unlocking remotely; Linux and macOS; a mode that proposes names; running
RunCommand under a reduced token or a virtual account; PowerShell 7 as an interpreter; blocking a
program at the moment it is created (a kernel callback, AppLocker or WDAC).
