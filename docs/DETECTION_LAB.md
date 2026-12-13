# Detection lab: replay real Windows telemetry

BruceEDR's replay engine plays a recorded attack through the same detection engine that watches a live machine. Until
now a recording had to be a BruceEDR scenario (`.jsonl`, see `Replay/scenarios/README.md`). It can now also be real
Windows telemetry:

| File | What it is |
| --- | --- |
| `.evtx` | A saved Windows event log, for example the Sysmon log exported with `wevtutil epl`. |
| `.xml` | Sysmon or Security events exported as XML: `wevtutil qe ... /f:xml`, or Get-WinEvent's `ToXml()`. |
| `.json`, `.jsonl` | Windows events as JSON lines, the way the OTRF Security-Datasets ("Mordor") ship them. |
| `.zip` | A `.zip` holding such a `.json` or `.xml` file. It is read in memory, nothing is unpacked to disk. |

The events become the same signals the live monitors produce, so a recording lights up the detections, the process
map, the file map, the network map, the ATT&CK coverage and incident triage. The recording's own clock is used: the same
file always gives the same verdicts.

Nothing here watches or changes the machine you replay on. Replay starts no monitor and acts on no process.

## 1. Record an attack in a test VM

Record only in a disposable virtual machine with a snapshot, never on a computer you use.

1. Install Sysmon in the VM. Either:
   - Windows 11 has Sysmon as an optional feature. As administrator:
     `Enable-WindowsOptionalFeature -Online -FeatureName Sysmon`, then `sysmon -i <your-config.xml>`.
   - Or download Sysmon from Microsoft Sysinternals and run `sysmon64 -accepteula -i <your-config.xml>`.

   Built-in and standalone Sysmon cannot be installed side by side. The config decides what is logged. Community
   configs such as SwiftOnSecurity's sysmon-config or Olaf Hartong's sysmon-modular are good starting points; Microsoft's
   Sysmon pages link to both. For a lab recording, make sure the config logs process creation (1), network connections
   (3), process termination (5), file creation (11), registry (12, 13, 14) and DNS (22). Image loads (7) and process
   access (10) are very loud; turn them on only for what you want to study.
2. Optional: to record Security event 4688 (process creation) as well, turn on the audit policy "Audit Process Creation"
   and the policy "Include command line in process creation events". Without the second one, 4688 has no command line.
3. Note the time, run the thing you want to record, then export the log, as administrator:

   ```
   wevtutil epl Microsoft-Windows-Sysmon/Operational C:\lab\run.evtx
   ```

   or as XML:

   ```
   wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml /e:Events > C:\lab\run.xml
   ```

   `/q:` takes an XPath filter if you want only part of the log. With PowerShell,
   `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational | ForEach-Object { $_.ToXml() }` gives the same XML,
   newest event first; BruceEDR puts the events back in time order.
4. Copy the file out of the VM.

A harmless way to try this: run `tools\simulate-benign-stealer.ps1` in the VM while Sysmon records. It writes a dummy
file named like a browser store under `%TEMP%`, zips it, and opens one connection to a public DNS resolver.

## 2. Replay it

- **Self-test:** put the file in a folder and run `BruceEDR.exe --selftest --verbose --scenarios <folder>`. Every
  `.jsonl`, `.evtx`, `.xml`, `.json` and `.zip` in the folder is replayed. For a recording, the self-test prints a
  `note:` line saying how many events were read and how many were skipped, and why. Skipped events do not fail the
  check; an event that could not be read, or lacks a field it needs, prints a `warning:` line and does. A recording with
  no expectations passes when at least one event became a signal; `--verbose` shows which rules scored which process.
- **Console:** in `BruceEDR.exe --console`, `replay <file>` replays it against a throwaway engine.
- **Desktop app, with detections:** the "Replay a recorded attack" list on the set-up page shows every scenario and
  recording in the app's `Replay\scenarios` folder. In an installed copy that folder is under Program Files, so copying a
  recording there needs administrator rights. The pids in a recording belong to the VM, not to your machine; the app
  replays in monitor mode with analyst actions off, as for any scenario.
- **Desktop app, maps only:** "Open an earlier session..." on the Process map, File map and Insights pages opens a
  recording from anywhere and draws what it did, without the detection engine.

## 3. Turn it into a regression test

```
BruceEDR.exe --convert-replay C:\lab\run.evtx C:\lab\run.jsonl
```

This writes a BruceEDR scenario. It never overwrites a file, needs no administrator, and starts no engine. Then:

1. **Scrub it.** A real recording carries user names, machine names, internal host names, share paths and sometimes
   secrets on a command line. Rewrite them. Replace real addresses with documentation ones (`203.0.113.0/24`,
   `198.51.100.0/24`).
2. **Trim it.** Keep the events that tell the story and enough ordinary ones to keep it honest.
3. **Add expectations by hand** to the `expect` list in the meta line, for example
   `"quarantine:pid=4816"`, `"rule:powershell-encoded-command:pid=4816"`, `"no-quarantine:pid=3120"`. The grammar is in
   `Replay/scenarios/README.md`. Write what should happen, not whatever today's engine happens to say.
4. Run `BruceEDR.exe --selftest --verbose --scenarios <folder>` and check that it passes and prints no `warning:`.

## 4. Public datasets

No dataset is bundled with BruceEDR. Two public sources are a good start; read each project's licence before you copy
anything from it into your own repository:

- **OTRF Security-Datasets** (formerly "Mordor"): recorded attack simulations, published as `.zip` files holding JSON
  lines of Windows events. BruceEDR reads them directly, or after `--convert-replay`. The project's README shows both an
  MIT badge and a GPL-3.0 section, so check which applies to what you take.
- **Atomic Red Team** (Red Canary, MIT licence): small, documented tests for ATT&CK techniques. It ships the tests, not
  recordings: run them in your VM while Sysmon records, as in section 1.

### The Security-Datasets JSON format

Each line is one event exported by a log pipeline. BruceEDR knows three shapes and reads them through the same mapper as
`.evtx` and XML:

| Shape | Event id | Source | Event fields |
| --- | --- | --- | --- |
| Flat | `EventID` | `SourceName`, `Channel` | beside the others at the top level |
| Winlogbeat 6 | `event_id` | `source_name`, `log_name` | in `event_data` |
| Winlogbeat 7 | `winlog.event_id` | `winlog.provider_name`, `winlog.channel` | in `winlog.event_data` |

The flat shape is what the dataset checked during development used: each line carries `@timestamp`, `TimeCreated`,
`Level`, `Task`, `Keywords`, `Message` and `ProviderGuid` beside the event's own fields, and no record number. NXLog's
flat export is read the same way; there, `ProcessID` and `ThreadID` belong to the service that wrote the event and are
ignored, and the event's own process is `ProcessId`. A line in any other shape is counted as skipped, never guessed at.

The event time is Sysmon's own `UtcTime`; a Security event is timed by `@timestamp` (or `TimeCreated`). In the dataset
checked, those two were eight hours off `UtcTime` on the very same Sysmon events, which would have played every Security
event eight hours away from the Sysmon events around it. Since every Sysmon event carries both clocks, BruceEDR measures
the offset between them; when all Sysmon events agree on one of a minute or more, it moves the other events by it and
says so in a note. A `.zip` entry larger than 512 MB unpacked is refused. An `.evtx`
inside a `.zip` is reported, not read: Windows reads `.evtx` only from a file, so unzip it yourself.

## What becomes a signal

| Event | Signal | Fields used |
| --- | --- | --- |
| Sysmon 1, process creation | ProcessStart | ProcessId, ParentProcessId, Image, CommandLine, User |
| Sysmon 3, network connection | NetworkConnect | DestinationIp, DestinationPort; only when `Initiated` is true |
| Sysmon 5, process terminated | ProcessStop | ProcessId, Image |
| Sysmon 7, image loaded | ImageLoad | ImageLoaded |
| Sysmon 10, process access | ProcessAccess | SourceProcessId, TargetProcessId, TargetImage, GrantedAccess |
| Sysmon 11, file created | FileCreate (`create`) | TargetFilename |
| Sysmon 12, 13, 14, registry | RegistryWrite | TargetObject, EventType (`create-key`, `delete-key`, `delete-value`, `set-value`, `rename-key`) |
| Sysmon 22, DNS query | DnsQuery | QueryName, QueryStatus |
| Sysmon 23 and 26, file deleted | FileDelete (`delete`) | TargetFilename |
| Security 4688, process creation | ProcessStart | NewProcessId, ProcessId, NewProcessName, CommandLine |

Everything else is skipped and counted, by reason, in the self-test's `note:` lines and the converter's output. Some
events are skipped on purpose, the same way the live monitors leave them out: an inbound connection, a process access
with rights BruceEDR does not score or a process opening itself, a DNS name such as `wpad` or the machine's own name, and
a 4688 when the same recording has Sysmon process creation (the start would count twice).

Sysmon 10 also logs the full-rights handles Windows hands out while it creates a process: to the parent (from
CreateProcess, not an open the live monitor sees), to csrss and to the console host. Unskipped, they scored the parent,
csrss and conhost for "injection-capable rights" on every process start in a real recording. A full-rights access within
a second of a recorded start, from that start's parent or from `csrss.exe` or `conhost.exe` in System32, is skipped.

### Processes and pids

Windows reuses pids. BruceEDR tells processes apart by pid and start time; Sysmon also gives each process a
`ProcessGuid`. When an event's ProcessGuid is not the one that last held its pid, and the recording has neither a stop
for the first process nor a start for the second (a Sysmon config that leaves out events 1 or 5 does this), BruceEDR adds
a stop for the first one just before, marked `inferred` in its detail. The self-test and the converter say how many.
Without it the two processes would be merged into one.

## Limits, honestly

- **Sysmon does not log file reads.** BruceEDR's live file monitor sees a stealer open a browser's `Login Data`; Sysmon
  only logs files that are created or overwritten. The credential-store rules therefore rarely fire on a Sysmon
  recording, unless the program copies the store to a new file.
- **No signal yet** for named pipes (17, 18), CreateRemoteThread (8), WMI (19 to 21), driver loads (6), process
  tampering (25), AMSI script content, or the minifilter's refusals. They are counted as skipped.
- **Registry renames** (14) are replayed as `rename-key`; the live monitor never produces them, so a rule that only
  leaves out `create-key`, `delete-key` and `delete-value` may score one.
- **No code signing or file hashing.** As for every replay, nothing is Authenticode-trusted and no image is hashed: the
  files are on the recording machine, not this one. The live engine lets signed Windows components that open other
  processes for a living off; replay cannot. In the dataset checked, a Windows service (svchost.exe running the theme
  service) opened each new console program with write rights and was scored a warning in replay; on a live machine it
  would be recognised as an installed Windows component.
- **The order is time order.** Events are sorted by their own time, ties broken by record number, so a network event
  that Sysmon logged a moment late still plays when it happened.
- **What was tested:** the XML, JSON and `.zip` paths, the mapping of every event above, skipped counts, pid reuse and
  the conversion round trip, with small synthetic Sysmon events written in the test suite, and a stealer-shaped and a
  benign recording through the real engine. The `.evtx` path is a thin adapter over the same parser; without
  administrator rights Windows offers no way to write Sysmon events into a test `.evtx`, so the tests only check that an
  exported Application log is read event by event and every event is counted. One small public Security-Datasets
  recording (a flat JSON `.zip` of Sysmon and Security events) was read during development; the three differences it
  showed (the field `EventType` in the flat shape, the eight-hour clock offset, the creation handles) are fixed and each
  is covered by a test with invented events. The dataset is not part of BruceEDR. Real Sysmon recordings from a lab VM
  should still be checked by hand.
