# Education: timed incident exercises

BruceEDR teaches incident response in four modules, **Beginner, Intermediate, Advanced and Mastery**. Each module has short
lessons with check questions, timed incident exercises, a grade and a certificate; Mastery also has rule-writing challenges.
There are 23 demo incidents, 18 lessons and 5 challenges. You can work an incident as a timed exercise, the way an analyst
in a security operations center (SOC) works a shift: alerts arrive while the clock runs, you acknowledge them, decide what each one is, contain
the real attacks, leave the false alarm alone and bring the machines back. At the end you get a report that walks
through every attack step by step, with response metrics (time to detect, time to contain, dwell time, MTTD, MTTR,
RTO and RPO met or missed), a grade, and for a whole module (or the starter set) a one-page PDF certificate.

Everything is a replay. The incidents are BruceEDR's own hand-written signal records played through the real
detection engine and the shipped rule packs on a clock. No malware, no EICAR file and no real address is involved,
no monitor starts, nothing needs an administrator, and nothing on your PC is changed. A containment you choose is
compared with the scenario's answers; it is never done to a real process.

## The four modules

| Module | For | Lessons | Incidents | Also |
| --- | --- | --- | --- | --- |
| Beginner | Someone who has never worked an alert | 5 | 1, 2, 4, 5, 11, 12 | Two false-positive controls |
| Intermediate | Someone who reads alerts and needs judgement | 5 | 3, 6, 7, 9, 13, 14 | |
| Advanced | Someone for whom the obvious answer is often wrong | 4 | 8, 10, 15, 16, 17 | |
| Mastery | An analyst who has finished the others | 4 | 18, 19, 20, 21, 22, 23 | Five rule-writing challenges |

An incident belongs to the module named by its `difficulty`. All modules are open; the order above is the one to follow, and
`--progress` says what to do next. The ten incidents numbered 1 to 10 are also the **starter set**: `--exercise` with no module
plays them, as it always did, and earns the starter set's certificate.

```powershell
.\BruceEDR.exe --exercise --module beginner                # the module's incidents in order, one grade, a module certificate
.\BruceEDR.exe --lessons                                    # list the lessons
.\BruceEDR.exe --lessons b2-reading-an-alert-and-a-score    # read one and see its check questions
.\BruceEDR.exe --lessons b2-reading-an-alert-and-a-score --answers 1,0,2   # grade your answers (0-based), pass is 2 of 3
.\BruceEDR.exe --progress                                   # your progress in plain words
.\BruceEDR.exe --progress --reset                           # forget it
```

Your progress is one small file, `education-progress.json`, in BruceEDR's local app data folder: lessons read and passed, the best
grade of each incident, finished module exercises and rule challenge results. It holds no name, account, host name or path. A file
that cannot be read is kept aside under another name and your progress starts empty. `--exercise --module` always records;
`--exercise`, `--exercise <n>`, `--lessons` and `--rule-challenge` record only when you add `--progress`.

A module certificate says "BruceEDR Beginner module (6 incidents)" and carries the same pseudonymous machine id and verification
code as the starter set's. `--verify-certificate` checks both kinds.

### Mastery rule-writing challenges

Mastery ends with five challenges (`rc-01` to `rc-05`, easiest first). Each is a replayed attack that no shipped rule scores. You
get a brief and three hints that help more each time, and you write a detection rule in the rule JSON format that
[docs/FIRST_RULE.md](FIRST_RULE.md) teaches. BruceEDR checks it with the engine's own rule loader: nothing you write is executed.

```powershell
.\BruceEDR.exe --rule-challenge                        # list them
.\BruceEDR.exe --rule-challenge rc-01                   # the brief
.\BruceEDR.exe --rule-challenge rc-01 --events          # read the events of the replay a rule can match on
.\BruceEDR.exe --rule-challenge rc-01 --hint 1          # hint 1, 2 or 3
.\BruceEDR.exe --rule-challenge rc-01 --rule my-rule.json   # grade your rule; add --progress to remember it
.\BruceEDR.exe --rule-challenge rc-01 --reveal          # the reference rule and why it is specific enough
```

The grade is out of 100 and each part says in a sentence why it passed or failed:

| Part | Points | What it checks |
| --- | --- | --- |
| Loads | 15 | The file is valid rule JSON (at most 20 rules and 64 KB) and every rule passes the validator. |
| Fires on the attack | 30 | A rule of yours scores the attacker's process. |
| Quiet on the look-alikes | 20 | It does not fire on the harmless processes in the same replay. |
| Quiet on a normal day | 15 | It does not fire on the benign developer day. |
| Specific | 10 | Not a catch-all, and not a rule on a program name or path alone: with its other conditions removed it would flag more than it does. A copy of the exact command line is refused as "a copy of the sample". |
| Described | 5 | A description and ATT&CK ids. |
| Sensible score | 5 | 20 to 60 for one rule. A rule that alone reaches the contain score is told why that is rarely right. |

The pass mark is 70, and the rule must also flag the attack, leave the look-alikes alone and stay quiet on the normal day,
because a rule on a name alone otherwise reaches 70.

## Running an exercise

In the desktop app, open **Exercises**. Choose **Full exercise** for the whole set and certificate, or **Single incident** to practise one scenario. Pick a playback speed and press Start. The live console opens automatically. Higher speeds also advance the clock used for grading. You can pause or change speed during the session.

From a terminal in the BruceEDR folder:

```powershell
.\BruceEDR.exe --exercise
.\BruceEDR.exe --exercise 10 --speed 5
.\BruceEDR.exe --exercise --learner model-answer --out .\exercise-output
.\BruceEDR.exe --verify-certificate .\exercise-output\exercise-certificate-20261213-093000.pdf
```

| Option | What it does |
| --- | --- |
| `--exercise` | Plays the starter set of ten incidents (1 to 10), one after another. |
| `--module <name>` | With `--exercise`: plays that module's incidents instead (`beginner`, `intermediate`, `advanced` or `mastery`). Earns the module certificate and records your progress. |
| `--progress` | With `--exercise <n>` or `--exercise`: remember the result in your progress file. On its own it prints your progress. |
| `--exercise <n>` | Plays one incident (its number, 1 to 23). One incident earns a report, not a certificate. |
| `--speed <n>` | Runs the exercise clock n times faster than real time (1 to 100). The grade's time limits are on the exercise clock, so a faster clock is a harder exercise. |
| `--learner <file>` | Plays a scripted learner instead of you typing (see below). `--learner model-answer` plays the calm analyst the grade is built around. |
| `--out <dir>` | Where the report and the certificate go. Without it: `BruceEDR exercises` in your Documents folder. |
| `--verify-certificate <file>` | Checks a certificate against its verification code (see below). |

While the exercise runs, the console streams every event as it happens: the time on the exercise clock, the incident
number, the process and pid, what it did, the rules that scored it with their points, how its score moved, and the
verdict (WARN or QUARANTINE, the name the code uses for a contain verdict). Type a command and press Enter at any time:

| Command | Meaning |
| --- | --- |
| `ack n` | Acknowledge incident n: you have seen its alert and you are on it. |
| `triage n` | You have looked at what happened and decided what it is. |
| `contain n <action> [pid]` | Contain it. Actions: `KillProcess`, `SuspendProcess`, `RemovePersistence` (these three need the pid), `BlockNetwork`, `IsolateHost`, `DisableAccount`. |
| `recover n` | Start bringing the machine back into service. Only after a containment. |
| `fp n` | Close it as a false positive: not an attack. |
| `status` | Every incident's state and first alert, and the clock. |
| `pause`, `resume`, `speed <n>` | Hold the clock, let it run again, change its speed. |
| `finish` | End now. The attacks do not stop because you left: whatever has not happened yet plays to its end first. |

Any action counts as acknowledging the incident if you had not done so. An action that makes no sense (recovering
before containing, acting on an incident that has not begun, containing before the incident's first attack step) is
refused with the reason, and the refusal is in the report.

### How the clock and the incidents work

- Incident 1 begins when the exercise starts. Each next incident begins 30 seconds after the previous one's last event,
  so the next alert can arrive while you are still working on the last one, as on a real shift.
- After the last incident's last event you have 10 more minutes on the exercise clock; then the exercise ends by itself.
  It ends sooner when every incident is closed (recovered, or marked as a false positive).
- A right containment ends the attack: its later steps do not happen, and the report shows them as prevented. This is
  a simplification. In real life you would confirm the attack is really stopped.
- The engine is the one `--selftest` replays with: the same thresholds (warn at 40, contain at 70), the same rule packs,
  nothing trusted. The first verdict on any process of an incident is that incident's first alert.

### A scripted learner

For tests and demonstrations, a JSON file can play the learner. Each action names the incident, what to do and when:
`at` (seconds on the exercise clock), `afterAlert` (seconds after the incident's first alert) or `afterStart` (seconds
after its first attack step). A script with a mistake is refused as a whole; it is never half played.

```json
{"actions":[
  {"incident":1,"do":"acknowledge","afterAlert":20},
  {"incident":1,"do":"contain","action":"KillProcess","pid":1530,"afterAlert":45},
  {"incident":1,"do":"recover","afterAlert":60},
  {"incident":5,"do":"false-positive","afterAlert":45}
]}
```

`do` is `acknowledge`, `triage`, `contain`, `recover` or `false-positive`. Without `--speed`, a scripted run plays
instantly and gives the same report every time.

## The incidents

| # | Incident | Difficulty | What it teaches |
| --- | --- | --- | --- |
| 1 | Phishing macro to a PowerShell download cradle | beginner | Word starting PowerShell is the strongest clue; AMSI shows the macro before PowerShell even starts. |
| 2 | Infostealer reading the browsers' password stores | beginner | Who reads a credential store matters more than the file; collect, stage and send happen within seconds. |
| 3 | Living off the land with mshta, certutil and regsvr32 | intermediate | Signed Windows tools used against you; the command line is the evidence, and the parent is the right target. |
| 4 | Persistence through a Run key, a scheduled task and the Startup folder | beginner | Attackers install more than one way back; killing a finished script does nothing. |
| 5 | A noisy developer build (is this an attack?) | beginner | The false-positive control: one rule warns on an ordinary build. Read the context before you contain. |
| 6 | A remote access trojan calling home | intermediate | Beaconing: each connection looks harmless, the rhythm does not. |
| 7 | Credential dumping from LSASS | intermediate | Built-in tools dumping credentials; once the dump exists, isolate and reset, killing the tool is too late. |
| 8 | Lateral movement through a remote service | advanced | Administrators' tools in an attacker's hands; this PC is a stepping stone to a server. |
| 9 | Data staging and exfiltration | intermediate | Gather, pack with a password, upload, delete: cut the network before the upload finishes. |
| 10 | Ransomware renaming the user's documents | advanced | The warning is the preparation. The encryption is caught too, as a mass rename, but only after ten documents are lost. You have about a minute. |
| 11 | A fake installer from a search ad | beginner | Where a file came from and where it runs from matter as much as its name; the installer is the parent to end. |
| 12 | A scheduled inventory job on a management server | beginner | The second false-positive control: read the parent, the account and the scope, then tune with a narrow exception, never by tool or switch. |
| 13 | Persistence hidden inside WMI | intermediate | The way back is in the WMI repository, not in a Run key; killing the PowerShell that WMI starts changes nothing. |
| 14 | DLL side-loading by a signed program | intermediate | A signature covers the program, not the libraries beside it; the genuine program is the one to stop. |
| 15 | A UAC bypass, then a service that runs as SYSTEM | advanced | Elevation puts the attacker outside your account and the process tree; killing the flagged process or disabling the user leaves the service running. |
| 16 | Code injected into a trusted program | advanced | After injection the harm is in a different process from the one the first alert names. |
| 17 | A trusted updater drops a second stage | advanced | A signature proves who built a file, not what it was told to run today; the updater has already exited. |
| 18 | The whole kill chain on one timeline | mastery | Five chapters on one PC in two process trees: the first process of the chain is the one to contain, not the loudest. |
| 19 | The needle in a noisy day | mastery | Three harmless warnings and one real chain in a long ordinary day: read the parent, the window and what is touched. |
| 20 | Living off the land only | mastery | No file is dropped and every tool is signed: the command line, the parent and the order are the evidence. |
| 21 | Evasion by renamed and masquerading tools | mastery | A name is not evidence: read the path, the parent and the arguments. |
| 22 | Two incidents at once | mastery | Decide by what each would cost, not by which alert is loudest or first; know what each action reaches. |
| 23 | The authorised tester | mastery | An alert is not an attack when there is a written scope: check the record, do not tune, keep the alerts as evidence. |

Each incident file (`Replay/scenarios/education/*.jsonl`) also states what to notice, the right containment, what a
security team would have done, and its recovery targets with the reasoning behind them. The report prints all of it.
The answers are at the end of this page, under a spoiler heading.

## What the measures mean

| Measure | Meaning |
| --- | --- |
| Time to detect (TTD) | How long the attack ran before BruceEDR raised its first alert: from the first attack step to the first warn or contain verdict. The engine decides this, not you. |
| Time to acknowledge (TTA) | How long the first alert waited before you acted on it. In a SOC this is the time an alert sits in the queue. |
| Time to contain (TTC) | From the first alert to the containment that actually stopped the attack. A wrong containment does not stop the clock. |
| Dwell time | How long the attacker was active: from the first attack step until it was contained. Never contained: at least the rest of the exercise. |
| Time to recover | From the first attack step until the machine is back in service: your containment and recovery decision plus the clean-up or restore time the scenario states. |
| MTTD, MTTA, MTTR | The M means mean: the average over the attack incidents that have a value. Here MTTR is the mean time to respond (alert to containment). Some teams use the R for recover, so the mean time to recover has its own line. |
| RTO | Recovery time objective: the longest the business can be without this machine. Met when your time to recover is within it. |
| RPO | Recovery point objective: the most data, measured in time, the business accepts to lose. |
| False positive | An alert on something that is not an attack. Handled well: checked, marked as a false positive, not contained. |
| Miss | An attack you never acted on, or closed as a false positive. |

How RTO and RPO are measured in the lab:

- Each attack states an RTO, how long recovery takes once you start it (and, for the ransomware, how long it takes if
  the files were already encrypted), and why. Your time to recover is the time from the first attack step to when you
  ran `recover`, plus that recovery time. Never recovered means RTO missed.
- An attack that destroys data names the step where the damage starts and the age of the last good backup. If you
  contain it before that step, nothing is lost. If not, the data lost is everything written since the last good backup.
  Attacks that destroy nothing put no data at risk and are not scored on RPO; stolen data is not lost data, and RPO does
  not measure theft. The report says separately whether data left the machine.

These are simulated measurements in a lab. Real incidents have unclear start times, slower restores and people to
coordinate; treat the numbers as practice, not as a benchmark of a real SOC.

## The grade

The grade is computed from the response the report measures, with the rubric below (it is data in
`Education/Grading.cs`, and the report prints it beside your score, incident by incident). Each part is scored per
incident and averaged, so a single incident is graded the same way as the set. A part no incident is scored on (no
false-positive control when you play one incident, say) is left out, and the percentage is taken over the rest. All
times are on the exercise clock.

| Part | Points | How it is scored |
| --- | --- | --- |
| Acknowledge speed | 15 | Per attack: time from the first alert to your first action on it. Within 2 min full marks, 5 min 75%, 15 min 50%, later 25%, never 0. |
| Containment speed | 20 | Per attack: time from the first alert to the right containment. Within 5 min full marks, 15 min 75%, 30 min 50%, later 25%, never 0. |
| Right containment | 20 | Per attack: your first containment was a right one 100%; right only after a wrong one 50%; never right 0. |
| Recovery time (RTO) | 10 | Per attack: back in service within the scenario's RTO 100%, otherwise 0 (never recovered counts as missed). |
| Data loss (RPO) | 10 | Per attack that puts data at risk: data lost within the scenario's RPO 100%, otherwise 0. Attacks that put no data at risk are not scored here. |
| False positives | 15 | Per false-positive control: marked as a false positive and not contained 100%; left alone without a decision 50%; contained 0. |
| No missed attacks | 10 | Per attack: you acted on it (acknowledged, triaged or contained) 100%; never acted on it, or closed it as a false positive, 0. |

| Grade | From | Meaning |
| --- | --- | --- |
| A | 90% | Excellent: fast, right and calm |
| B | 80% | Good: a few slow or wrong calls |
| C | 70% | Fair: the basics are there |
| D | 60% | Needs practice |
| F | 0% | Not yet: replay the incidents and read the walkthrough |

## The certificate

Completing the whole set writes a one-page PDF beside the report: the title, the exercise set, the grade with the score
for each part, the date, the BruceEDR version, a machine ID and a verification code. There is no name field: the
certificate identifies a machine, not a person.

The machine ID does not expose the hardware. It is a SHA-256 hash of the Windows MachineGuid together with a fixed
BruceEDR salt, cut to 16 hex characters in four groups (for example `3F2A-9C01-77BE-04D1`). The same PC always gets the
same ID, but the ID cannot be turned back into the MachineGuid. No hardware ID, serial number, MAC address, user name or
computer name is read or printed. If the MachineGuid cannot be read, a random ID is created once and kept in your own
app data folder (`%LOCALAPPDATA%\BruceEDR\education\machine-id.txt`), and the certificate says the ID is random.

The verification code is an HMAC over the grade, the part scores, the date, the set, the version and the machine ID.
`BruceEDR.exe --verify-certificate <file>` on any copy of BruceEDR reads what the page shows and checks it against the
code, then checks that the file is byte for byte the one BruceEDR writes for those fields: exit code 0 means it matches,
1 means something was changed, added or saved again by another program, 2 means the file could not be read as a BruceEDR
certificate (check the original). Be honest about what this proves: it catches casual edits, but the key ships inside
this open-source program, so it cannot stop a determined forger.

## For developers: the model the desktop app binds to

The engine and the content live in `Education/`; the command line is `Hosting/ExerciseCommandLine.cs` (exercises, lessons and
progress) and `Hosting/RuleChallengeCommandLine.cs`.

- `Modules` lists the four modules; `ExerciseCatalog.StarterSet` is incidents 1 to 10; `LessonCatalog` loads and grades
  `Education/lessons/<module>/*.json` (a file with any problem is not loaded and every problem is reported); `ProgressStore`
  keeps `education-progress.json`; `RuleChallengeCatalog` and `RuleChallengeChecker` load and grade the challenges.

- `ExerciseCatalog` loads the incidents (`ExerciseIncident`: the `TraceScenario` and its `IncidentInfo`).
- `ExerciseSession` is the exercise: `Start`, `AdvanceTo`, `Finish`, the learner actions (`Acknowledge`, `Triage`,
  `Contain`, `Recover`, `MarkFalsePositive`, each returning an `ExerciseActionResult`), `Progress()` (an
  `IncidentProgress` per incident with its `IncidentStatus`), `Lines`, and the events `LineAdded` (one
  `ExerciseStreamLine` per stream line, in order) and `StateChanged`. It has no timer of its own.
- `ExercisePlayer` drives a session from a clock at a speed (changeable, with `Paused`); the clock and the wait are
  injected. `ScriptedLearner` plays scripted actions at their exact times.
- `ExerciseReportBuilder.Build` gives the `ExerciseReport` (incidents, `SetMetrics`, `Grade`, explanations);
  `ExerciseReportMarkdown.Render` exports it.
- `Certificate.From`, `CertificatePdf.Write` and `CertificatePdf.Verify`; `MachineIdentifier.ForThisPc`.

## Writing your own incident

An incident is an ordinary replay scenario (see [the scenario format](../Replay/scenarios/README.md)) with its
expectations, so `--selftest` proves it still detects, plus one extra line that the replay parser treats as a comment:

```json
{"#":"exercise","exercise":{"order":24,"title":"...","difficulty":"beginner","techniques":["T1059.001"],"attackStartMs":4000,"falsePositive":false,"summary":"...","notice":["..."],"containment":{"accept":[{"action":"KillProcess","pid":1530}],"best":"...","soc":"..."},"recovery":{"rtoMinutes":60,"restoreMinutes":20,"rtoReason":"...","rpoMinutes":1440,"backupAgeMinutes":480,"damageAtMs":null,"rpoReason":"..."},"exposureAtMs":null,"story":[{"at":4000,"text":"..."}]}}
```

Every offset (`attackStartMs`, `damageAtMs`, `exposureAtMs`, each story `at`) must match a step, every pid in `accept`
must be in the trace, and a false-positive control accepts no containment. An incident with any problem is not loaded,
and the exercise refuses to start and lists the problems. Use RFC 5737 documentation addresses and example domains
only, and no real names or secrets.

## Limits

- The incidents are synthesised, not captured: they prove the rules fire on the stated signals, not that a live
  monitor would see them. In the ransomware incident the renames carry their new names, as a replay or the folder
  watcher gives them; a live rename event names only the old file, so on a live machine the mass-rename check learns
  the new extension when the program opens the renamed file or writes a copy beside it, or counts the ransom notes
  instead. A program that encrypts a document in place and keeps its name is not seen at all.
- The metrics are simulated. Restore times and recovery targets are stated by each scenario, not measured.
- A right containment ends the attack in the replay; a wrong one changes nothing. There is no partial containment.
- The verification code detects casual edits only (see above).
- Lesson files and challenge definitions are read from the folders beside the program only; there is no custom content folder yet.
- In the desktop app the same exercise is the Exercises page (Ctrl+Shift+E): choose the set or one incident and a
  speed, act on each incident with its buttons, and watch the stream in the live console window. The report, the grade
  and the certificate are the ones described here.

## Answer key (spoilers)

| # | Right containment (any one) | RTO | RPO |
| --- | --- | --- | --- |
| 1 | KillProcess on pid 1530, or IsolateHost | 60 min | no data at risk |
| 2 | KillProcess or SuspendProcess on pid 2260, or IsolateHost | 2 h | no data at risk |
| 3 | KillProcess on pid 3220 (mshta, the parent), or IsolateHost | 60 min | no data at risk |
| 4 | RemovePersistence on pid 4210 | 60 min | no data at risk |
| 5 | None: mark it as a false positive | none | none |
| 6 | KillProcess or SuspendProcess on pid 6230, or IsolateHost | 2 h | no data at risk |
| 7 | IsolateHost, or DisableAccount | 4 h | no data at risk |
| 8 | IsolateHost, or DisableAccount | 4 h | no data at risk |
| 9 | IsolateHost, BlockNetwork, or KillProcess or SuspendProcess on pid 9540 | 2 h | no data at risk |
| 10 | KillProcess or SuspendProcess on pid 10320 (not the PowerShell child); not IsolateHost | 8 h | 4 h; contain before the first rename |
| 11 | KillProcess on pid 11210 (the installer), or IsolateHost | 2 h | no data at risk |
| 12 | None: mark it as a false positive, then tune narrowly | none | none |
| 13 | RemovePersistence on pid 13210, or IsolateHost | 2 h | no data at risk |
| 14 | KillProcess or SuspendProcess on pid 14210, or IsolateHost | 2 h | no data at risk |
| 15 | RemovePersistence on pid 15310, or IsolateHost | 4 h | no data at risk |
| 16 | IsolateHost, BlockNetwork, or KillProcess or SuspendProcess on pid 16150 (the sync program, not the script that exited) | 2 h | no data at risk |
| 17 | KillProcess or SuspendProcess on pid 17330 (the second stage, not the updater), or IsolateHost | 4 h | no data at risk |
| 18 | KillProcess on pid 18300 (the PowerShell Word started) or on pid 18200 (Word), or IsolateHost | 12 h | 4 h; contain before the first rename |
| 19 | KillProcess or SuspendProcess on pid 19430 (hidden PowerShell), or IsolateHost | 4 h | no data at risk |
| 20 | KillProcess or SuspendProcess on pid 20300 (PowerShell), KillProcess on 20200 (wmic.exe), or IsolateHost | 2 h | no data at risk |
| 21 | KillProcess on pid 21240 (the fake svchost.exe), or IsolateHost | 3 h | no data at risk |
| 22 | KillProcess or SuspendProcess on pid 22310 (spoolhlp.exe); not IsolateHost | 8 h | 4 h; contain before the first rename |
| 23 | None: mark it as a false positive after checking the scope record | none | none |
