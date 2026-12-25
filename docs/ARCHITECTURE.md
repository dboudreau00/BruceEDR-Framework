# How an event becomes a score, a verdict and an action

This page follows one thing that happens on a computer all the way to the screen. Names such as
`BruceHost.OnVerdict` point into the code: open the file beside this page and read the method, the
comments there explain why it is written the way it is. Words that are new are in
[GLOSSARY.md](GLOSSARY.md).

BruceEDR is a prototype for learning, so this page also says where the model is thin.

## The words, in the order things happen

| Word | What it is | Where it lives |
| --- | --- | --- |
| **signal** | One thing that happened, in a fixed shape: its kind (process start, file create, network connect, DNS query, registry write, ...), the process id and name, a path or address, a timestamp. Monitors produce them, and a replay trace is a file of them. | `Signal` and `SignalKind` in `Core/Models.cs` |
| **reason** | One observation that added (or took away) points: the points, the engine's words, the id of the rule that scored it and its ATT&CK technique ids. | `ReasonEntry` in `Core/Models.cs` |
| **score** | The running total of a process's reasons. | `ThreatProfile` in `Core/Models.cs` |
| **verdict** | The engine's decision after a signal: `Allow`, `Warn`, or `Quarantine`. In this project `Quarantine` is only the code's name for the **contain verdict**: the score reached the contain score. It is a decision, not an action. | `Verdict` in `Core/Models.cs` |
| **incident** | Everything known about one flagged process: an id (`BR-<date>-<number>-<pid>`) given at its first warn or contain verdict, its reasons, its verdict and what was done. Later evidence is an update to the same incident. The app's Incident triage keeps a saved copy of each one. | `IncidentId` on `ProfileSnapshot`; `IncidentCase` in `Assistant/Triage.cs` |
| **action** | Something done to a process or the machine because of a verdict: suspend, block its network access, move its staged archives into the vault, end it, collect a forensic package, isolate the host, notify a webhook. | `PlaybookAction` in `Response/Playbook.cs` |
| **playbook** | An ordered list of rules that turns a verdict into actions. | `Response/Playbook.cs` |

An **event** on the Live events screen is a log line (a verdict, an action, an error), not a signal.

## The path

```text
monitor -> signal -> queue -> owner thread -> engine: reasons -> score -> verdict
                                                                          |
                          screens, logs, SIEM  <---  host: playbook -> actions
```

**1. A monitor emits a signal.** `Monitoring/` holds them: an ETW kernel session (process, image
load, file and TCP events, IPv4 and IPv6), separate ETW sessions for DNS, AMSI script content,
registry writes and process-to-process handle access, a WMI process monitor as a fallback, and
a folder watcher for archives. Each one calls `BruceHost.EnqueueSignal` (`Core/BruceHost.cs`).
Nothing below the level ETW reports is visible, and the named-pipe signal has no live monitor at all.
A file opened by its short 8.3 name (`USERDA~1`) is looked up on a thread of its own, so that the rules see the long name. When
the file is gone by then, or a program opens such names faster than they can be looked up, the rules see the path as far as it is
known. In the second case the log names the program, a program that asked for more than its share gets a reason of its own
(`builtin-short-name-flood`), and a name that fits a store the rules watch is filled in without asking. A short name on another computer, or one without a tilde that a program chose itself,
is not looked up. While the registry monitor runs on the kernel's own events instead of the Windows registry provider, most writes
into keys that already exist are not seen; that is stated as limited monitoring.

**2. Three queues.** A process start or stop goes into its own queue, analyst and config commands
into a control queue, and everything else into the signal queue. The owner thread (`OwnerLoop`)
drains the control queue first, then every pending start and stop, and only then takes one signal.
The ordering matters: the start of a process is what tells the engine that a pid has a new owner,
so it must not be lost behind a flood of file events. When a queue is full the signal is dropped
and counted. The log says how many were lost, once a minute at most, and so does the status bar while
the app runs the engine itself. Windows can throw events away too, before BruceEDR reads them, when a session's buffers are full.
Every 30 seconds the host asks each session for that count: the first loss is a warning in the log, and the count is in the status
(`eventsLost`) and in the status bar's dropped number. When BruceEDR reads too slowly Windows drops whole buffers instead. Those are
counted apart (`buffersLost`, and "+ N buffers" in the status bar), because nobody can say how many events were in them.

**3. One owner thread.** Exactly one thread reads and changes detection state, so nothing needs a
lock. `BruceHost.Dispatch` hands the signal to `DetectionEngine.Ingest`
(`Detection/DetectionEngine.cs`). Slow work (a memory scan, taking a program file apart)
runs on a scan thread of its own and posts its result back to the owner thread as another command.
What the engine has to know at once (who signed the file, its hash) is read with a time limit of a few
seconds (`Security/BoundedRead.cs`), because a program can hold a lock on its own file. A file that
cannot be read in time is not verified, and not verified is not trusted; it is asked for again. A
program on a network share is not opened at all and counts as not verified.

**4. The engine turns a signal into reasons.** `Ingest` first settles identity: a `ProcessStart`
for a pid that already has a record starts a new record, because Windows has given the number to a
new process. Then it looks the process up against your watchlist (an `allow` entry stops all
scoring). Then, by kind of signal, it runs the **built-in heuristics** compiled into the engine
(`RuleProcessStart`, `RuleFileCreate`, `RuleNetwork`, `RuleRegistry`, `RuleDns`, ...), the **JSON
rules** (`EvaluateDeclarativeRules`, which asks `RuleEngine.Evaluate` in `Detection/RuleEngine.cs`
which rules match), and the **indicator feeds** (`MatchIndicators`). Every one of them scores
through `DetectionEngine.Score`, which adds a `ReasonEntry` to the process's record. A program
you allowed, and a process Windows runs protected, never gain points.

**5. The engine decides.** `Decide` works out an effective score: the total, minus the trust
discount when the program is signed by a publisher on your trusted-publisher list (the signature is
only checked once the score is high enough to matter, because checking is slow). It compares that
with the **warn score** and the **contain score**. A watchlist entry is a floor on the verdict,
applied after scoring, so a program you named by hand stays contained even if it is signed. Two
rules keep the log readable: a warn is raised once per escalation, and once a process has had a
contain verdict, further evidence is reported as a `Warn` whose trigger ends `(incident update)`,
and only when a new ATT&CK technique appears. The result is a `DetectionResult` holding the
verdict, the trigger and an immutable `ProfileSnapshot` that any thread may read.

**6. The host acts, or says what it would have done.** `BruceHost.OnVerdict` receives it.

- A `Warn` is logged and nothing more.
- A contain verdict is logged (as `[QUARANTINE]` in the console and the log, the wire name) and
  the playbook is asked what to do (`Playbook.Decide`). A watchlist conviction adds Suspend and a
  firewall block whatever the playbook says.
- The **containment guard** can refuse the whole thing for a process that keeps Windows running or
  that you put on a safe-process list: the verdict is recorded and nothing is done.
- In **monitor mode** it stops here. The log says `monitor mode, nothing done; enforce would run
  '<rule>' -> <actions>`, which is how you judge a playbook against your own machine before
  arming it.
- In **enforce mode** the suspend runs immediately on the owner thread, because freezing the
  process first is what makes every later step safe against its pid being reused. The slower
  actions (firewall block, moving staged archives into the vault, collecting a forensic package,
  ending the process) are queued to the response worker, a thread that does nothing else. A suspend
  that fails is retried no sooner than a minute later. A contained process that another program
  resumes is suspended again at its next event.

**7. The screens and the sinks read snapshots.** The dashboard, the process map, incident triage
and the console read `ProfileSnapshot`s; the log writes `incidents.jsonl` and the tamper-evident
`audit.log`, and the Forwarder companion, which follows the same events over the hub, sends them to a SIEM
through its syslog and webhook sinks (`docs/COMPANIONS.md`).

## A pid names a process only while it runs

A process id is a number Windows hands to a running process and takes back when it exits. Soon
after, it can give the same number to a different program. Everything above is built around that:
the engine starts a fresh record at every process start, a late event from a dead process is
matched to the dead process and not to its successor, and the host checks that the pid still
belongs to a process created at the expected time and started under the expected name before it
suspends one. A program can rename its own running file, so its trust, signature and hash are read
from the file the kernel says it runs now, not from the path it was started from. When you read a log, a pid
without a time beside it does not identify anything. The pids in a replay are made up, and the app
refuses every analyst action during one for that reason.

## The playbook

Without a playbook file the host uses a built-in ladder. These are tried in order, and **every
rule that matches adds its actions**, until one with `stop` matches. A rule matches when every
criterion it sets holds:

| # | Rule | Matches when | Orders |
| --- | --- | --- | --- |
| 1 | `credential-theft-critical` | score 90 or more, the program is not from a trusted publisher, and a technique starting `T1003` was seen | Suspend, CollectTriage, FirewallBlock, QuarantineFiles, NotifyWebhook, Kill; then stop |
| 2 | `high-score-untrusted` | score 70 or more (or the contain score, when you set that lower) and not from a trusted publisher | Log, Suspend, CollectTriage, FirewallBlock, QuarantineFiles, NotifyWebhook |
| 3 | `script-host-credential-theft` | score 70 or more (or the contain score, when you set that lower), the name is a script host (`powershell.exe`, `cmd.exe`, `wscript.exe`, ...), and a technique starting `T1555` (stored credentials) was seen, whoever signed the script host; then stop | Log, Suspend, CollectTriage, NotifyWebhook |
| 4 | `scripting-host-suspicious` | score 40 or more and the name is a script host (`powershell.exe`, `cmd.exe`, `wscript.exe`, ...) | Log |
| 5 | `observe` | score 1 or more | Log |

Rule 3 exists because a script host is signed by Microsoft whatever script it runs, so "not from a
trusted publisher" never holds for it. It suspends that one process and does not block the network:
a firewall block is on the program's path, which would cut every PowerShell on the machine off.
Rule 4 only logs for the same reason. Up to 3.6.0 it also ordered FirewallBlock, so one script host at
score 40 in enforce mode took the network away from every PowerShell and cmd on the PC. If you want a
block for a script host, write it in your own playbook file, in a rule without `Suspend`, and know that
it is machine-wide.

The same holds for any installed program (signed, in a folder only administrators can write): any user
can start one with words on its command line that earn a contain verdict. When the process could be
frozen, `FirewallBlock` is left out for such a program and the closing line of the containment says so. A
program that could not be frozen, one a user dropped somewhere, and one your watchlist quarantines are
blocked.

`QuarantineFiles` moves staged archives into the encrypted vault; it is the only thing in the
project that is a quarantine. `IsolateHost` is never in the default ladder and needs a second
opt-in. `Kill` ends the process and what it had started, except the programs the containment guard
refuses (Windows programs, the safe-process lists, security products), which the log then names. It destroys what is only in memory, so the ladder
collects a forensic package first. The package holds the file's hash, the modules, the command line and
the connections, not the program's memory: Scout's `MemoryDump` step is what keeps that. `autoKill` in the configuration adds an end, once the process
has been suspended, to every contain verdict that enforce mode acts on, whatever the playbook says.

To use your own, point `response.playbookPath` in `bruce.config.json` at a file like this one. Rule
names must be unique; an invalid rule is skipped with an error and the rest load (a limit that cannot be
read, such as a name pattern written without the brackets of a list, makes a rule invalid), and a file that
cannot be read at all falls back to the built-in ladder, because an empty playbook would turn every
response off while the agent still looked healthy.

```json
{
  "rules": [
    { "name": "known-good-backup", "processNameGlobs": ["backup-agent.exe"], "stop": true },
    {
      "name": "credential-theft",
      "minScore": 90,
      "requiredTechniques": ["T1003"],
      "requireUntrusted": true,
      "actions": ["Suspend", "CollectTriage", "FirewallBlock", "Kill"],
      "stop": true
    },
    {
      "name": "contain-and-vault",
      "minScore": 70,
      "requireUntrusted": true,
      "actions": ["Log", "Suspend", "FirewallBlock", "QuarantineFiles"]
    },
    { "name": "observe", "minScore": 1, "actions": ["Log"] }
  ]
}
```

The first rule is the suppression idiom: it matches a known-good program, orders nothing, and
`stop` shadows every rule below it. `processNameGlobs` take `*` and `?`. A required technique
`T1003` also matches `T1003.001`, but a required sub-technique matches only itself. The actions
are `Log`, `Suspend`, `FirewallBlock`, `QuarantineFiles`, `Kill`, `IsolateHost`, `CollectTriage`,
`NotifyWebhook` and `ScanWithAntivirus` (ask the installed antivirus about the program file, see
[AV_SCANNING.md](AV_SCANNING.md)); the list is ordered, and everything before `Kill` runs before
the process is ended.

## Where it is thin

- **One host.** There is no fleet view and no central policy.
- **Programs on network shares are not verified.** The service would have to sign in to that server to
  read the file. A signed tool started from a share is scored like an unsigned one.
- **Telemetry limits.** It sees what ETW reports, plus a driver that is lab-only. From ETW a rename
  arrives with the old name only, so a rule cannot see what a file was renamed to; there is no live
  pipe monitor; file contents are not inspected. The built-in mass-rename check
  (`Detection/FileBurstAnalyzer.cs`), which looks for ransomware encrypting the user's documents,
  works around the missing name: it counts the renames by one program, learns the new extension
  when the program opens the renamed file or writes a copy beside it, and otherwise counts the same
  note left in each folder. Writes are not reported, so a document encrypted in place under its own
  name is not seen.
- **A score is a hypothesis.** Reasons are added up, not proved. A built-in check and a rule that
  describe the same behaviour on the same event are counted once (the heavier one scores, and a rule
  wins a tie because it quotes the evidence), and a repeated behaviour is capped per target, but two
  different checks that merely overlap in meaning can still both add points, so read the reasons,
  not just the total.
- **Response is a guess too.** A false positive that is suspended can be released from the
  dashboard; one that is ended cannot.

## Where to read next

| To learn about | Open |
| --- | --- |
| how a rule is written and tested | [FIRST_RULE.md](FIRST_RULE.md), `rules/detection/README.md` |
| the replay format | `Replay/scenarios/README.md`, `Replay/TraceFormat.cs` |
| process lineage and pid reuse | `Core/ProcessTree.cs` |
| the order of the response, and why | `Core/BruceHost.cs` (`OnVerdict`), `Response/ResponseManager.cs` |
| what is never contained | `Response/ContainmentGuard.cs`, `safe-processes/README.md` |
| Scout, the exact-name tripwires that act on their own switch | [SCOUT.md](SCOUT.md), `Companions/BruceEDR.Scout/ScoutEngine.cs` (`Observe`, the dispatcher and the runners; Scout runs as its own program, see [COMPANIONS.md](COMPANIONS.md)), `Core/BruceHost.cs` (`ScoutAct`) |
| how incidents are explained | `Assistant/Triage.cs`, [TRIAGE_PERSONA_INSTRUCTIONS.md](TRIAGE_PERSONA_INSTRUCTIONS.md) |
