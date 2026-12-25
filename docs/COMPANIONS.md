# Companion programs

BruceEDR keeps its core small. The parts that talk to other products, or that act on the PC by their own rules, run
as separate programs next to the core. The installer selects the antivirus bridge; Scout and the Forwarder are
optional (add them with Apps > BruceEDR > Modify). They are called **companions**:

| Companion | Program | Windows service | What it handles |
| --- | --- | --- | --- |
| Scout | `BruceEDR.Scout.exe` | `BruceEDRScout` | Scout's exact-name tripwires (`docs/SCOUT.md`) |
| Forwarder | `BruceEDR.Forwarder.exe` | `BruceEDRForwarder` | the syslog and webhook outputs for a SIEM |
| Antivirus bridge | `BruceEDR.AvBridge.exe` | `BruceEDRAvBridge` | the antivirus second opinion, the Microsoft Defender events, VirusTotal (UnpacMe remains disabled) |

The core never needs a companion. With none installed it runs exactly as before, without the parts above. Nothing is
configured in a second place either: a companion reads its own section of the same `bruce.config.json`, and the desktop
app edits that file whether a companion is installed or not.

This page says how the core and a companion talk to each other, where their files are, and how to write a companion of
your own. Read it next to `docs/ARCHITECTURE.md`.

## Choose features

A new MSI install selects the antivirus bridge and leaves Scout and the Forwarder out: the shipped config switches on Microsoft Defender's detections and the antivirus second opinion, which are the bridge's work. An upgrade keeps each companion as the installed version had it, except that upgrading from 3.8.0 or earlier, which had no companions, selects all three so existing integrations remain available. The configuration needs no migration. Selecting a feature installs its service without enabling any disabled rules or outputs.

In the feature tree select the services you need. For a silent install with Scout alone, pass `ADDLOCAL=Core,Scout`. The other feature names are `Forwarder` and `AvBridge`. To remove only Scout, run the MSI in maintenance mode with `REMOVE=Scout`. First run `BruceEDR.exe --scout-unlock` if a lockdown is active. Keep the Scout executable installed until unlock succeeds. All services can be stopped during unlock.

While a lockdown is in force the installer refuses to remove Scout, alone or with the rest of BruceEDR, and changes nothing. The wizard shows an error that names the unlock command with its full path (`"C:\Program Files\BruceEDR\companions\BruceEDR.Scout.exe" --scout-unlock`); a silent run ends with exit code 1603 and the same text in its log. This works from a window that is not elevated too, which cannot even list Scout's protected folder: while a lockdown lasts, Scout keeps a small note, `scout\public\scout-lockdown.flag` under `%ProgramData%\BruceEDR`, in a folder of its own that every account can read and only SYSTEM and administrators can change. It says only that a lockdown is in force and since when. It holds no secret, and the lockdown record and the unlock key stay in the protected folder above it. The installer looks for the note by name. Scout writes it after the record and removes it before the record, and the Scout service puts it right within about 30 seconds of starting (a lockdown that began under an older version has no note until then). Without a note, the installer still refuses, a step later and as SYSTEM, which can read the record itself, but then shows only the general "ended prematurely" page and the reason is in the log (`msiexec ... /l*v <log file>`). If you delete the record by hand, as the manual recovery in `docs/SCOUT.md` says, the Scout service removes the note on its next check; delete `scout\public\scout-lockdown.flag` yourself if Scout is not running, or the installer keeps refusing.

The companions share one runtime in the companions directory. Removing the last companion removes that runtime. Forwarder reloads the webhook secret after `--set-webhook-secret` without a restart.

**A companion service you stopped stays stopped through a repair or an upgrade.** Both take the services away and put them back, and both remember first whether each one was running: a service that was stopped is set up again and left stopped, and the installer's log says so (`installed and left stopped, as it was before the upgrade`). A fresh install, and a feature added later, always start the service. So does any doubt: an upgrade from 3.9.2 or earlier (those versions keep no record, so their stopped services are started again), or a record that cannot be read, is not from this upgrade, or is not understood. A security service comes back unless it is known that you stopped it. The record is a value under `HKLM\SOFTWARE\BruceEDR\Repair`, which only SYSTEM and Administrators can change; it is read once and believed for one hour. A record is deleted as soon as it has been used, and the key goes with the last one (and `HKLM\SOFTWARE\BruceEDR` with it when nothing else is in it), so a finished upgrade or repair, and an uninstall after one, leave no BruceEDR key in the registry; removing a companion also forgets what was recorded for it. An empty key that 3.9.3 to 3.11.0 left behind goes with the first record a later upgrade or repair forgets, or with `BruceEDR.exe --purge`. A stopped service still starts again at the next boot, because it is set to start automatically. To keep a companion off for good, remove its feature. A repair you cancel half way is undone the same way: a service the repair had already started again is stopped before its old files are put back, so no file is left to be deleted at the next restart, and then started again if it was running before. A service you had stopped stays stopped.

**An upgrade that fails or is cancelled puts the old version back**, with its companion services. One you had stopped stays stopped; only after an upgrade from 3.11.3 or earlier that ended before the old version had noted it, or from 3.9.2 or earlier, it is started. A cancelled first install removes the services it had created. A cancelled uninstall puts each companion service back as it was: on its own config, and stopped if you had stopped it. A companion service that ran from another folder (a copy from the zip) is replaced by the installed one and put back in its own folder when the installation is undone, unless a standard user can change that folder. An upgrade keeps a companion on the config it was installed with (`--install --config <path>`); versions up to 3.11.4 noted no such path. If a companion's program is missing or damaged, a repair or an uninstall goes on without it; a repair puts the program back. Only a Scout lockdown that is not finished still stops the removal of Scout.

The core service is not a companion and does not follow this rule. An upgrade or a repair of an install that had the BruceEDR service puts the service and its watchdog task back and starts them, whether they were running or not: the watchdog restarts a stopped service anyway. A cancelled uninstall starts it too, unless you had stopped both the service and its watchdog and the app was not monitoring in its place. To stop the core for good, remove it with `BruceEDR.exe --uninstall` (administrator).

## The door: a local pipe

The core opens one named pipe, `\\.\pipe\BruceEDR.Companions`, when its engine starts, and closes it when the engine stops.
It is called the hub. A companion connects to it, says who it is, and from then on:

- the core streams every event it logs to the companion, each with a number;
- the companion can send events and detections of its own;
- Scout can ask the core to do something that must stay consistent with the engine's records (suspend or end a process,
  take a triage package, vault a file, isolate the PC);
- the core can hand the antivirus bridge a program to scan.

### Why a pipe, and why only this pipe

A pipe is a file-like object that exists on one PC. This one is made on purpose so that **nothing can reach it from another
PC and no ordinary user can open it**:

- its access list gives full control to SYSTEM and to the Administrators group, and to nobody else;
- the NETWORK account is denied, and Windows is asked to refuse remote clients as well, so even a PC that shares pipes over the
  network does not share this one;
- the access list is part of the call that creates the pipe, so there is no moment in which it exists with another one;
- the first instance is made so that it fails when the name is already taken. A program that made a pipe of that name first
  (a standard user can) does not get joined: the hub says "the pipe name is already in use", stays closed and tries again every
  30 seconds until the name is free;
- the hub asks Windows which account a program that connected runs as, and closes the connection unless it is SYSTEM or an
  elevated administrator;
- a companion, for its part, connects only to a pipe that belongs to SYSTEM or the Administrators group and whose server is
  `BruceEDR.exe` or `BruceEDR.Gui.exe` in a folder that standard users cannot change, and connects at the "identification" level so that the server could never act as the companion. When it
  refuses a server, its status file gives the reason at every try, and its log says it at once (a `WARN` line such as
  `refused the pipe 'BruceEDR.Companions': the pipe's server is 'powershell.exe', not BruceEDR`) and then at most once an hour
  while it goes on. Once it has reached the core again, a later refusal is logged at once.

The pipe is deliberately not the control API (`api.control`). That API is for outside automation over HTTP, is off by
default, and uses a token. The pipe has no token and no network side: the access list is the whole of its access control.

Because the access list names Administrators, a program that runs without administrator rights cannot open the pipe even
when the person is an administrator (their filtered token does not carry the group). The companions run as SYSTEM, and the
desktop app runs elevated, so neither is affected.

### What a companion can and cannot make the core do

Nothing a companion sends can change the config, a key, a rule or the response mode: the hub has no message for any of them
and the code behind it never reads one from the pipe. The core also checks everything again:

- an `act` message is accepted only from Scout, never about pid 0, pid 4 or the core itself, and always with the start time of
  the process it is about. A process whose pid now belongs to another process is refused. The containment guard, the vendor
  list and the safe-process lists apply as they do to a button an analyst presses, and the same events and the same
  suspend record are written;
- host isolation uses the core's own `response.isolationAllowlist`; an allowlist sent over the pipe is ignored, and an empty
  one is refused;
- a detection (`ingest-detection`) is accepted only from the antivirus bridge, only for a process whose pid **and** start
  time still match, and scores once for each process and reason;
- an event a companion sends is stamped with its name in `Source`. One that claims to come from the core, or from another
  companion, is refused. A companion may send 200 events a second at most; the rest are dropped and counted.

## The conversation (protocol version 1)

Every message is one JSON object with a `"t"` member (its type). On the wire it is a 4-byte little-endian length followed by
that many bytes of UTF-8 JSON, at most 4 MiB (4,194,304 bytes). A message with a member the reader does not know is read
normally (the member is ignored), and a message of a type the reader does not know is ignored and logged once. A frame that is
not valid JSON, or is longer than the limit, ends that one connection and no other.

Companion to core:

| `t` | Members | Meaning |
| --- | --- | --- |
| `hello` | `proto` (1), `name` (`scout`, `forwarder` or `avbridge`), `version`, `pid`, `command` (optional) | The first message. While the program that holds a name still runs, a second copy of it is answered with `bye` and `taken`, and the first stays connected; a new connection from the same program, or after that program ended, replaces the older one. `command` is true for a command such as `--submit` that runs beside the service: the two stay connected together, and requests go to the service only. |
| `subscribe` | `events` (true), `sinceSeq` (optional) | Follow the event stream. With `sinceSeq` the stream resumes after that number; without it, from now. |
| `ingest-event` | `event` (a BruceEvent as in `incidents.jsonl`, in its native form) | The core logs it through every sink. At most 64 KiB. |
| `ingest-detection` | `pid`, `processStartUtc`, `points` (1 to 100), `source` (`antivirus`, `virustotal`, `defender`), `reasonId`, `summary` | Points for one process. Antivirus bridge only. |
| `act` | `id`, `action`, `pid`, `processStartUtc`, `runId`, `args` | Scout only. Actions: `suspend`, `kill`, `resume`, `triage`, `quarantine-image`, `memory-dump`, `isolate`, `release-isolation`, `firewall-block`. |
| `ping` | none | Answered with `pong`. A companion pings every 10 seconds. |

Core to companion:

| `t` | Members | Meaning |
| --- | --- | --- |
| `welcome` | `proto`, `serverVersion`, `seq`, `ring`, `first`, `run`, `runStart`, `previousRun` | The answer to `hello`: the number of the last event so far, the size of the replay ring, and the oldest number still in it. `run` names this run of the core and `runStart` is the number before its first event; `previousRun` is the run before it on this PC, left out when the core does not know (all three since 3.11.4). |
| `event` | `seq`, `event` | One event of the core. A companion does not get back the events it sent itself. |
| `gap` | `from`, `to` | Events `from` to `to` were not delivered. The companion writes an event about it. |
| `act-result` | `id`, `ok`, `message` | The answer to an `act`. |
| `request` | `id`, `kind` (`scan`), `pid`, `processStartUtc`, `processName`, `imagePath`, `incidentId` | Work for the antivirus bridge (the playbook action ScanWithAntivirus). Logged and dropped when none is connected. |
| `refused` | `for`, `reason`, `again` (optional) | An event, a detection or a message was not taken, and why. A companion may ignore it. `again` holds the detection when nothing was scored only because the engine's queue was full: it is taken when it is sent again. The antivirus bridge does that five times at most, after 2, 10 and 30 seconds and 2 and 5 minutes. Every other refusal is final. |
| `pong`, `bye` | `reason`, `last`, `taken` for `bye` | `bye` comes before the core closes the connection (a protocol version it does not speak, too many companions, or the core stopping). |

### Numbers, the ring and gaps

The hub numbers every event and keeps the last `companions.eventBuffer` of them (20,000 by default) in a ring. A companion
that was stopped remembers the number of the last event it handled in `companions\<name>.cursor`, and subscribes with
`sinceSeq` set to it when it starts again. If the ring has already forgotten some of what it missed, the hub says so with a
`gap`. Numbers only go up within a run of the core. A new run starts them from the clock, so they are higher than those of the
run before unless the PC's clock was set back in between. That is why `welcome` names the run, and the companion keeps that name in
`companions\<name>.run`. When it differs from the run of the saved number, that number says nothing about the new run, whether it is higher or
lower: the companion follows from the new run's first event, so what the core logged before the companion started arrives, and it reports
one gap for what the earlier run may still have logged. A new run's first numbers go to what the core logged before it opened the pipe, so a
companion that was away is handed that too. A core or a companion before 3.11.4 does not know the run's name; the two still work
together, and go by the numbers alone.

A companion's position stays on the PC when BruceEDR is uninstalled and its data is kept. When the service is made again where there
was none (not by an upgrade), the position is marked as one of an earlier install: the companion follows the new run from its first event, notes that in its
log, and reports no gap, because nobody was there to miss anything.

When the core stops and a companion was handed every event, the `bye` says so: `last` is the number of the run's last event. The
companion keeps that with its cursor. When the next run it meets says in `previousRun` that it followed directly on that one, the numbers
in between were never events: the companion reports no gap and says in plain words that the core was restarted and that it had been handed
every event of the run it followed last (the Forwarder in an `INFO` event with the trigger `core restarted`, the antivirus bridge in its
log). When `previousRun` names another run, the core started and stopped once or more while the companion was away, and those events never
reached it: that is a gap. A core that cannot name its previous run (one before 3.11.4, or the first run that keeps the name) leaves the
companion without that knowledge; it then says the same sentence, which claims nothing about a run it never met.

The cursor is saved a moment after an event is handled, so after a crash the last few events can arrive twice. A companion
treats an event it has already handled as harmless.

A companion writes each gap as a `WARN` event (trigger `forwarder gap` or `antivirus bridge gap`), so it is in the incident file.
The numbers themselves are not on the events in that file, so the core writes them beside them, and a gap can be read there:

- when the first companion connects in a run: `companion hub: the events of this run are numbered from N` (a run no
  companion connects to writes no hub lines at all);
- when it stops, in a run a companion connected to: `companion hub stopped after event number S`, and how far each
  companion that follows the stream had been handed it ("had been handed every event", or "up to number L");
- if a companion had not been handed every event by then, one `WARN` line with the trigger `unconfirmed at shutdown` names
  them: "Events numbered L+1 to S (up to ...) had not been handed to the Forwarder when BruceEDR stopped". They are the last
  lines of that run in the file.

A companion that had not been handed everything when the core stopped, or whose core ended without a `bye` (a crash), reports one
gap after the restart, ending at N - 1. Of that gap only the
numbers up to S were events; S + 1 to N - 1 were never used, unless the core ran in between without the companion: the incident file
then holds the lines of that run too, and all of its events are in the gap. Without such a run a gap that starts after S lost nothing,
and one that starts at or before S lost exactly the events the `unconfirmed at shutdown` line lists.

A client that falls behind loses events first (the ring is the queue: what it did not read before the ring turned over is
announced as a gap). A client that falls behind again and again, or that stops reading altogether, is disconnected. The core is
never slowed by a companion: logging an event is a lock and a signal, and never waits for a reader.

## The files of a companion

Everything a companion writes by itself is under `C:\ProgramData\BruceEDR\companions`, made with an access list that gives
SYSTEM and Administrators full control and inherits nothing. A folder that a standard user created first is refused.

| File | What it holds |
| --- | --- |
| `<name>.status.json` | Written every 5 seconds: name, version, pid, when it started, state (`starting`, `running`, `degraded`, `stopping`), whether the hub is `connected` or `retrying`, the number of the last event, counters, the last problem. Never a secret. |
| `<name>.cursor` | The number of the last event handled. |
| `avbridge.requests.json` | Today's (UTC) number of VirusTotal requests, shared by the antivirus bridge and command line runs, so the daily limit holds over a restart. A date and a number only. |
| `<name>.run` | Which run of the core that number belongs to. `core.run` is the core's own: the name of its last run. |
| `logs\<name>.log` | A small rolling log (1 MiB, three older files kept). Never a secret. |

The core, the desktop app and the doctor read the status files, never the pipe. A status is **fresh** when it was written in
the last 20 seconds and its process still exists; otherwise the companion is not running. A file that is cut off or edited is
reported as damaged, not trusted.

## The command line every companion has

```
BruceEDR.Scout.exe --install       install and start the Windows service (administrator)
BruceEDR.Scout.exe --uninstall     stop and remove the service (administrator)
BruceEDR.Scout.exe --status        running or not, from its status file (exit code 0 running, 1 running with a problem, 2 not running)
BruceEDR.Scout.exe --doctor        check this PC for it; starts and changes nothing (exit code 0, 1 warnings, 2 problems)
BruceEDR.Scout.exe --console       run it in this window instead of as a service (administrator); Ctrl+C stops it
BruceEDR.Scout.exe --version
BruceEDR.Scout.exe --config <path>
```

The service is created to start automatically a little after the core (delayed start), runs as LocalSystem, and the service
manager restarts it after 5 seconds, then 30 seconds, then 5 minutes, counting failures from the last day. There is no
scheduled task: those recovery actions are its watchdog. They also run when a companion cannot start (its folder or its config cannot
be trusted, for example): it then stops with an error code, and Windows tries again after the same waits, every 5 minutes in the end. It does not depend on the core service, on purpose: Scout's
tripwires and the forwarder's queue should keep working while the core is stopped, and the core never waits for a companion.
`--install` refuses a program in a folder that a standard user can write, and a config that a standard user can change, for the
same reason the core does: the service runs as SYSTEM.

**One copy at a time.** A companion that finds another copy of itself running does not start: it names the process id of the other one
and how to stop it (`sc stop <service>`), and `--console` ends with exit code 2. So stop the service before you use `--console` beside
it. The core holds to the same rule: the copy that is connected keeps its place, a second one is turned away and asks again only at a
slow pace, up to every 30 seconds.

The old command names of the core keep working. `BruceEDR.exe --scan file` finds `BruceEDR.AvBridge.exe` beside itself (in
`companions\` first), runs it with the same arguments on the same console, and returns its exit code. A file name without a
folder means the folder you are in. When the companion is not installed it prints which installer feature to add and exits
with code 2.

## Scout in particular

`BruceEDR.Scout.exe` is the whole of Scout's engine (`docs/SCOUT.md`). The core has no Scout engine: it reads Scout's files and answers
the app's and the console's questions from them, and it runs the steps Scout asks for through the hub.

- **Off releases the watcher.** Starting with 3.9.1, Scout leaves the process watcher stopped while its mode is off. Saving a change to Dry run or Armed starts it. The service still handles configuration changes and lockdown recovery.
- **It watches by itself.** When enabled, it starts a kernel event session of its own, `BruceEDR-Scout` (process events only; the core's sessions are
  `BruceEDR-Kernel` and the others), and falls back to WMI when that cannot start, the same fallback the core uses. A core that is
  stopped, busy or in monitor mode does not stop it. Only one Scout runs at a time (a machine-wide lock named
  `Global\BruceEDR-Scout`, SYSTEM and Administrators only): a second one, such as `--console` beside the service, says so and does not start.
- **It reads its own config.** `scout.*` and `response.isolationAllowlist` from `bruce.config.json`, the same file as everything else. It
  refuses a config a standard user can change, keeps working on what it has when a reload is refused, and applies a reload that disarms
  immediately (waiting steps are cancelled). With no readable config it does nothing and says why.
- **Steps the core does.** `Suspend`, `Kill`, `CollectTriage`, `MemoryDump`, `FirewallBlock`, `QuarantineImage` and `IsolateHost` (and the
  release of isolation) are `act` messages. The core checks the start time of the process again, the containment guard, the vendor list and
  the safe-process lists, and writes its own events and records. With the core away each answers "needs the core engine" and the rest of the
  schedule runs. Isolation is released by the Scout program itself when the core cannot be reached, so an unlock never waits for it.
- **Steps it does itself.** Everything else: `Log`, `Notify`, `MessageUser`, `FlushDns`, `LockSession`, `LogOffUser`, `BlockImage`,
  `NetworkCut`, `UsbLock`, `RunCommand`, `PowerOff`, `RequireUnlock`, the lockdown record and its drift check, the boot loop breaker.
- **Events.** Every event Scout raises is sent to the core as `ingest-event` (the core logs it through every sink, so a `Notify` reaches the
  forwarder and the SIEM as before) and one line of it goes to `companions\logs\scout.log`. Its run history (`scout\history.jsonl`) is
  written by Scout whether or not a core is there.
- **Its files.** `scout\` under `%ProgramData%\BruceEDR` is the same private folder as before: the lockdown record, the password files, the
  acknowledgements, the run history and the status file (`status.json`) that the app and the core read. One folder inside it, `public\`, is
  readable by every account and holds only the lockdown note the installer looks for (see Choose features); nothing else is ever put there.
- **Commands.** `BruceEDR.exe --scout-test`, `--scout-set-password`, `--scout-ack-commands`, `--scout-ack-poweroff` and `--scout-rearm`
  read or write Scout's files and run in either program with the same code. `--scout-unlock` changes the PC, so the core passes it to the
  Scout program (on the same console, with its exit code); the app's unlock gives the Scout program the password on its standard input.

## Writing a companion of your own

A companion is a small program that references the core assembly and gives the shared runner one object:

```csharp
return await CompanionRunner.Run(args, new MyCompanion());
```

`MyCompanion` implements `ICompanion`: a descriptor (its short name, service name and program name), `StartAsync` (set the
callbacks of `context.Hub`, start your threads, return), `StopAsync`, `DoctorAsync`, a one-line `StatusDetail`, and the
commands it adds to the command line. The runner does the rest: the command line above, the service, the connection to the hub
(retrying every 1 to 30 seconds while the core is down, and never throwing out of its loop), the log, the status file.

The hub knows three names today: `scout`, `forwarder` and `avbridge`. A program that says hello with another name is told
`bye`. This is on purpose: the hub is a boundary, and what a companion may do is decided in the core, per name. Your own
companion can still be built and run against a core you changed, but it cannot join a stock core.

## The Forwarder

`BruceEDR.Forwarder.exe` sends the core's events to a SIEM. It subscribes to the hub, remembers the number of the last event in
`companions\forwarder.cursor`, and hands each event to the syslog and webhook outputs of `telemetry.syslog` and `telemetry.webhook`,
formatted as `telemetry.format` says. Nothing about those outputs changed: the same TLS rules, the same single allowed host for the
webhook, the same secret handling (the secret is read from its protected file and never written to a log, a status file or an event) and
the same bounded queue of 4,096 events.

An event that did not reach the receiver at all (no connection, no answer in time, a name that does not resolve) stays first in
line and is tried again, after 1 second and then with a growing wait of up to a minute; the events after it wait behind it. Up to
4,096 events wait in memory; when they are full, the oldest are dropped and counted, and the output is reported as failing. An
answer that is not a success, such as HTTP 400 or 503, is final: that event is counted as lost and the next one is sent. When the
Forwarder stops, it spends at most 3 seconds an output on what still waits, and says in one `WARN` event how many events were
left. After a timeout an event can arrive twice.

- It reads `bruce.config.json` itself, refuses it while a standard user could change it, and makes an output again when a setting of that
  output (or the webhook's secret file) changes; what waits goes to the new one. Any other save of the config leaves its connections alone. While it runs, a file that is missing or holds a value that cannot be
  used changes nothing: the outputs stay as they are and it says so. A relative path in the config means beside `BruceEDR.exe`, not beside the Forwarder.
- Its status file shows `received`, `syslogSent`, `syslogFailed`, `syslogDropped`, `webhookSent`, `webhookFailed`, `webhookDropped`,
  `queueDepth` and `gaps`, and the last problem of an output. When an output starts failing, or works again, it says so once in an event
  that the core logs. Its own log says it at once too, and then, while the output keeps failing, again after 1 minute, 2, 4 and so on
  up to once an hour, instead of every 2 seconds; the status file keeps the latest count of lost events all the time.
- `--test-outputs [--json]` and `--set-webhook-secret` are its own commands; `BruceEDR.exe` runs them for you. `--doctor` checks the
  config, the secret file's permissions and the connection to the core, and sends nothing.
- With `companions.hub.enabled` false, or the core not running, it has nothing to send. When the core is back it asks for what it missed.
