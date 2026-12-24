# Detection lab: replay real Windows telemetry

BruceEDR's replay engine plays a recorded attack through the same detection engine that watches a live machine. A
recording can be a BruceEDR scenario (`.jsonl`, see `Replay/scenarios/README.md`) or real Windows telemetry:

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
   Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational |
     ForEach-Object { $_.ToXml() } |
     Set-Content -LiteralPath C:\lab\run.xml -Encoding UTF8
   ```

   This PowerShell command writes the newest event first. BruceEDR restores time order.
   Redirecting `wevtutil qe` output can produce XML in a local code page without an encoding declaration.
   For a bare `<Event>` or `<Events>` export with invalid UTF-8, BruceEDR tries Windows-1252 and reports
   that choice in a note. Check non-ASCII names and paths against the source. For other code pages,
   prefer the original `.evtx` or export again as UTF-8.
4. Copy the file out of the VM.

A harmless way to try this: run `tools\simulate-benign-stealer.ps1` in the VM while Sysmon records. It writes a dummy
file named like a browser store under `%TEMP%`, zips it, and opens one connection to a public DNS resolver.

## 2. Replay it

- **Self-test:** put only recordings and scenarios in a dedicated folder and run `BruceEDR.exe --selftest --verbose --scenarios <folder>`.
  The search includes all subfolders and tries every `.jsonl`, `.evtx`, `.xml`, `.json` and `.zip`. Keep configuration
  files, schemas and unrelated archives elsewhere. For a recording, the self-test prints a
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
- **Desktop app, the Detection lab page** (Ctrl+Shift+L): pick a recording or a scenario from anywhere and a rule set
  (the rule packs, the Sigma rules, both or neither, or Sigma rules from a folder you pick), replay it, and read which
  rules fired on which process, which steps scored, and what was missed. The live console window streams every event.
  "Save as a regression scenario..." writes the run as a `.jsonl` scenario with a `rule:` expectation for every rule
  that fired, through the same code as `--convert-replay` below.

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
says so in a note. The files in one `.zip` may unpack to 512 MB together; a file that does not fit is refused. An `.evtx`
inside a `.zip` is reported, not read: Windows reads `.evtx` only from a file, so unzip it yourself.

One replay is one computer. If the recording holds events of several, the computer with the most events BruceEDR replays
is kept, because a process id names a process only on the PC it ran on. One replay is also at most 30 days: of a longer
log, the newest stretch is kept, and a stretch with only a few events is passed over. Both kinds of left-out events are
counted in the notes, with the computer names or the dates that were kept. To replay another part, export only that part.

## What becomes a signal

| Event | Signal | Fields used |
| --- | --- | --- |
| Sysmon 1, process creation | ProcessStart | ProcessId, ParentProcessId, Image, CommandLine, User, ParentImage, ParentCommandLine |
| Sysmon 3, network connection | NetworkConnect | DestinationIp, DestinationPort; only when `Initiated` is true |
| Sysmon 5, process terminated | ProcessStop | ProcessId, Image |
| Sysmon 7, image loaded | ImageLoad | ImageLoaded |
| Sysmon 10, process access | ProcessAccess | SourceProcessId, TargetProcessId, TargetImage, GrantedAccess |
| Sysmon 11, file created | FileCreate (`create`) | TargetFilename |
| Sysmon 12, 13, 14, registry | RegistryWrite | TargetObject, EventType (`create-key`, `delete-key`, `delete-value`, `set-value`, `rename-key`) |
| Sysmon 22, DNS query | DnsQuery | QueryName, QueryStatus |
| Sysmon 23 and 26, file deleted | FileDelete (`delete`) | TargetFilename |
| Security 4688, process creation | ProcessStart | NewProcessId, ProcessId, NewProcessName, CommandLine, ParentProcessName |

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

Most recordings begin while Word, Explorer and the services are already running, so their own starts are not in them. A
process start names its parent all the same, so BruceEDR puts that parent before the child as a process that was already
running, as the live agent is told of one: the rules that read a parent see it, the process map draws it, and it is never
scored. The self-test and the converter say how many. Where Sysmon could not tell the parent (it writes `-`), nobody is
named.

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
  is covered by a test with invented events. The dataset is not part of BruceEDR. In a Windows 11 VM, a Sysmon
  recording produced 818 signals and five verdicts from both the EVTX file and the UTF-8 XML export.

## Sigma rules

[Sigma](https://github.com/SigmaHQ/sigma) is the open format detection engineers share rules in: one YAML file per
rule, with a log source, named selections and a condition. BruceEDR reads Sigma rules, translates each one into its own
rule model, and runs them beside the JSON rule packs: on live monitoring, in every replay (the desktop app, the
console's `replay`, `--selftest`) and in the reasons under "why it flagged". A rule is translated **exactly or not at
all**: when BruceEDR cannot match precisely what the rule says, the rule is left out and you are told why. It never runs
a cut-down version that fires on more, or on fewer, events than the Sigma rule describes.

### Adding rules

1. Put `.yml` (or `.yaml`) files in `rules\sigma` beside the program, the same place as `rules\detection`. Subfolders
   are read too, so a checkout of a SigmaHQ folder can be dropped in as it is. A file whose name starts with `_` is
   skipped. The folder is `detection.sigmaRulesPath` in `bruce.config.json` (default `rules/sigma`; blank turns Sigma
   rules off; they also go off with `detection.enableRuleEngine`).
2. See what translates before anything runs:

   ```powershell
   BruceEDR.exe --sigma-report "C:\path\to\your\sigma\folder"
   ```

   Every rule is printed as `loaded` (with its BruceEDR id, level, points and ATT&CK techniques) or `left out` with the
   reason. It reads files only and needs no administrator. The exit code is 1 only when a file cannot be read at all
   (not YAML, larger than 256 KB); a rule that does not translate is not an error.
3. Try them against the scenarios: `BruceEDR.exe --selftest --verbose --sigma <folder>` loads them beside the JSON
   packs, prints which were left out, and replays every scenario. A scenario can expect a Sigma rule by its BruceEDR
   id: `rule:sigma-<the rule's id>:pid=4816`.
4. On the installed agent, copy the files into `C:\Program Files\BruceEDR\rules\sigma` (an elevated editor or
   PowerShell) and use `reload` in the console, or restart monitoring in the app. The start-up log says
   `sigma rules: N loaded, M left out`, with one line per rule left out.

**A file a standard user can change is not loaded.** A Sigma rule scores processes, and in enforce mode enough points
contain one, so the agent loads only files that SYSTEM, Administrators and TrustedInstaller alone can change (the check
the safe-process lists use). Under `C:\Program Files\BruceEDR` that is already so. A file in a folder you own is
refused with a warning that names the account that can change it; `--sigma-report` and `--selftest` read such folders
anyway, because they act on nothing.

Each Sigma rule becomes a BruceEDR rule with the id `sigma-<id>` (or `sigma-<file name>` when it has no id). Its
title, description, author, references and false positives are kept, so "why it flagged" shows them. It scores a
process once, however often the process repeats what it describes.

### How a rule becomes a score

| Sigma `level` | Severity | Points |
| --- | --- | --- |
| informational | informational | 5 |
| low | low | 15 |
| medium | medium | 30 |
| high | high | 45 |
| critical | critical | 60 |

The Lab and `--selftest` warn at 40, so there one `high` or `critical` Sigma rule warns about a process. A new install
warns at 50: there one `critical` rule warns and one `high` rule needs a second piece of evidence (the Aggressive
profile warns at 40). No single Sigma rule contains a process: that takes a second piece of evidence, as it does for the JSON packs. A rule with no
level, or a level Sigma does not define, is left out.

`tags` of the form `attack.t1059` or `attack.t1059.001` become the rule's ATT&CK techniques (`T1059`, `T1059.001`) and
count in the coverage matrix. Other tags (`attack.execution`, `cve.*`) are ignored.

**What is counted once, and what is not.** BruceEDR's own built-in checks read some of the same signals a rule reads (a Run
value, a browser store, an archive in Temp, Word starting PowerShell). When a rule, from a JSON pack or from Sigma, shares an
ATT&CK technique with a built-in check's reading of the same signal, the engine counts that observation once, with the
heaviest of them (a rule wins a tie, because its reason quotes the evidence). That is the only grouping there is. Two rules
with no built-in check between them are not grouped with each other, even when they read the same event and share a
technique: a pack rule at 40 and its Sigma copy at 45 both score, 85 in all, which is past the default contain line of 70.
So do not keep both a pack rule and its Sigma copy. To see what a copy would add, replay one event with both loaded and
read the reasons under "why it flagged" (`--selftest --verbose` prints every reason with its points) before you rely on it.

### What translates

Log sources (`logsource`): `product: windows` with one of the categories below. A rule with a `service` (security,
sysmon, powershell and so on) or another category is left out.

| Sigma category | BruceEDR signal | What matches |
| --- | --- | --- |
| process_creation | ProcessStart | a process started (not the list of processes already running when monitoring began) |
| file_event | FileCreate | a file was created or overwritten (a plain open of an existing file or folder never matches) |
| file_delete | FileDelete | a file was deleted, or opened to be deleted when closed |
| network_connection | NetworkConnect | an outbound connection this machine opened |
| dns_query | DnsQuery | a process looked up a name |
| image_load | ImageLoad | a process loaded a DLL or other image |
| process_access | ProcessAccess | one process opened a handle to another |
| registry_event | RegistryWrite | any registry change: value set, key created, key or value deleted or renamed |
| registry_set | RegistryWrite | a value was set |
| registry_add | RegistryWrite | a key was created |
| registry_delete | RegistryWrite | a key or value was deleted |

Fields (the Sysmon names the SigmaHQ taxonomy uses):

| Sigma field | Categories | BruceEDR rule field | Notes |
| --- | --- | --- | --- |
| Image | every category except process_access | imagePath | The process that did it. A value that only names the file (`endswith: '\cmd.exe'`) is matched against `processName`, which is the same test and works when only the name is known. |
| SourceImage | process_access | imagePath | As Image. |
| CommandLine | process_creation | commandLine | |
| ParentImage | process_creation | parentName | File-name forms only (`endswith: '\winword.exe'`): rules see the parent by its file name. Any other form is left out. |
| User | every category | user | DOMAIN\user. Replayed Sysmon and Security events carry it; the live monitors do not attribute a user yet. |
| TargetFilename | file_event, file_delete | filePath | |
| DestinationIp | network_connection | remoteAddress | |
| DestinationPort | network_connection | remotePort | |
| Initiated | network_connection | (always 'true') | Every network signal is a connection this machine opened, so `'true'` always holds and `'false'` never does. |
| QueryName | dns_query | domain | |
| ImageLoaded | image_load | filePath | |
| GrantedAccess | process_access | desiredAccess | Exact masks only (`0x1010`, a list of them). |
| TargetObject | registry_* | registryTarget | The key and value name, `HKLM\...` or `HKU\<sid>\...`, as Sysmon writes it: every control set is `CurrentControlSet`, and an unnamed value is `(Default)`. |
| EventType | registry_* | detail | SetValue, CreateKey, DeleteKey, DeleteValue, RenameKey, RenameValue. |

Modifiers that translate exactly:

| Modifier | Becomes |
| --- | --- |
| (none) | the whole field equals the value; `*` and `?` are wildcards, `\*` and `\?` a literal star and question mark, `\\` one backslash |
| contains, startswith, endswith | substring, prefix and suffix tests |
| all | every value in the list must match (without it, any one value is enough) |
| re | a .NET regular expression, searched anywhere in the field, case-sensitive as Sigma says; `re\|i`, `re\|m`, `re\|s` set ignore case, multiline and dot-matches-newline |
| cidr | address range membership, IPv4 and IPv6 |
| windash | a `-` or `/` that starts a switch may also be `/`, `-`, an en dash, an em dash or a horizontal bar, as pySigma expands it (at most three in one value) |
| exists | `true`: the field has text; `false`: it has none |
| cased | case-sensitive comparison (matching is case-insensitive otherwise) |

`null` and `''` both mean "the field has no text": BruceEDR's signals do not tell an empty field from a missing one.
Plain matching is case-insensitive, as Sigma's is.

Conditions: `and`, `or`, `not`, parentheses, `1 of` and `all of` a search identifier or a pattern of them
(`selection_*`), `1 of them` and `all of them` (identifiers starting with `_` are not part of "them"), and a list of
conditions (any one of them). A selection that is a list of maps is any one of the maps. BruceEDR's rule model is an OR
of clauses, each "all of these and none of those", so a condition is rewritten into that form; `not` over a selection
with several fields becomes several clauses. A rule that would need more than 256 clauses is left out (split it, or
write its filters as single-field lists).

### What is left out, and why

| Sigma rule uses | Why BruceEDR leaves it out |
| --- | --- |
| A field not in the table above (OriginalFileName, Hashes, ParentCommandLine, IntegrityLevel, CurrentDirectory, TargetImage, CallTrace, Details, DestinationHostname, QueryResults, Signed, and the rest) | The signal has nothing to compare it with. Dropping the test would fire on events the rule excludes; dropping the branch, on fewer. The report names the field and why. |
| base64, base64offset, utf16le, utf16be, utf16, wide | They match encoded bytes or encodings of the value, which are not translated. |
| gt, gte, lt, lte, neq, the date modifiers, expand, fieldref | Not translated (expand needs a processing pipeline; fieldref compares two fields of one event). |
| A keyword search (a list of plain strings, or `'\|contains': ...` with no field) | BruceEDR's signals have no raw event text to search. |
| `\| count() by ...`, `near`, `timeframe`, correlation rules | They count or order several events; BruceEDR's rules look at one event at a time. |
| `x of` with a number other than 1 | Only `1 of` and `all of` translate. |
| `action: global` rule collections, Sigma filters (meta rules) | Write the rule out in full in one document. |
| `status: deprecated` or `unsupported` | Its authors say it should not be used. |
| A logsource with a `service`, another category, or a product other than windows | BruceEDR has no signal for it. |
| A rule whose translation fails BruceEDR's own rule checks | For example a regular expression that matches any text. The engine's message is the reason. |

### Live monitoring and replay are not the same data

A rule that translates exactly can still see less on a live machine than Sysmon would record:

- The kernel's process-start event names only the program file, not its folder. `Image|endswith: '\x.exe'` works on
  the name; for `Image|contains: '\Temp\'` BruceEDR asks Windows for the path of the running process, so a program that
  has already ended by then is missed. For other kinds the image comes from the process's record, which gains the full path at its
  first image load.
- The registry monitor reports only autostart and defence-evasion keys, and a registry name can begin at the first label the monitor saw.
  It does not report renames; replayed Sysmon events 14 do.
- The process-access monitor reports only sensitive rights (memory read or write, thread creation, terminate).
- `User` is carried by replayed events, not by the live monitors.
- A filter (`not`) on the program's folder or on `User` needs the field to be there. When the live signal has only the
  file name, because the process had already exited, or no user, the rule stays silent: it cannot tell whether the filter
  would have left the event out.

### What was tested

The xUnit suite translates each modifier and condition form above, checks the field table of every category, the level
and tag mapping and every reason a rule is left out, runs the translated rules through the real rule engine and the
real detection engine on synthetic signals, replays the shipped infostealer scenario with two Sigma rules expected to
fire (and fails it without them), checks the folder trust check with a fake and with the real permissions of a folder in
the user's Temp, and checks that the three example rules in `rules\sigma` load, fire on what they describe, and fire on
no shipped scenario. The examples are the project's own, written for BruceEDR; no SigmaHQ rule is shipped. Running a
large SigmaHQ checkout on a live machine has not been measured; `--sigma-report` on it first says how much would load.
