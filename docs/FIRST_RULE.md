# Write your first rule

You will write a detection rule for something BruceEDR does not catch today, prove with a replay
that it is **your** rule that fires, make it stop flagging a harmless look-alike, and then watch
your own words appear in the app under "why it flagged". It takes about half an hour, needs no
malware, and does not touch anything on the machine. Steps 1 to 6 need no administrator rights;
only the last copy into the installed folder does.

The behaviour: **shrinking the storage that holds the volume shadow copies.** Shadow copies are how
Windows restores earlier versions of files, so ransomware gets rid of them before it encrypts. The
shipped rules score deleting them outright (`recovery-shadow-copies-deleted` warns on
`vssadmin delete shadows /all /quiet`). There is a quieter way: shrink the space they may use, with
`vssadmin resize shadowstorage /for=C: /on=C: /maxsize=401MB`, and Windows deletes the copies that no
longer fit. No shipped rule looks at that.

If a word is new, [GLOSSARY.md](GLOSSARY.md) has it. How an event becomes a score is in
[ARCHITECTURE.md](ARCHITECTURE.md). The full rule format is in
[`rules/detection/README.md`](../rules/detection/README.md) and the trace format in
[`Replay/scenarios/README.md`](../Replay/scenarios/README.md).

## 1. Where the files are, and a scratch folder

BruceEDR reads rules from `rules\detection` and scenarios from `Replay\scenarios`, **beside the
program that runs**. Which folder that is depends on how you run it:

| You run | Rules are read from |
| --- | --- |
| the installed program | `C:\Program Files\BruceEDR\rules\detection` (saving there needs an elevated editor) |
| a build from source | the copy the build made under `bin\x64\Release\net8.0-windows\rules\detection`, not the one in the repository: edit the repository file and the old copy is still what runs until you build again |
| `BruceEDR.exe --selftest --rules <folder> --scenarios <folder>` | exactly the folders you name |

The last row is the one to use while you write. Make a scratch folder holding **a copy of the
shipped rules**, so your rule runs beside the ones that already exist:

```powershell
$bruce = "C:\Program Files\BruceEDR"        # for a source build, use bin\x64\Release\net8.0-windows in your clone
$work  = "$env:USERPROFILE\first-rule"

New-Item -ItemType Directory -Force "$work\rules", "$work\scenarios" | Out-Null
Copy-Item "$bruce\rules\detection\*.json" "$work\rules"
```

Each time you want to try something, run:

```powershell
& "$bruce\BruceEDR.exe" --selftest --verbose --rules "$work\rules" --scenarios "$work\scenarios"
```

`--selftest` loads every rule file in the folder, checks each one, and replays every `.jsonl`
scenario through the real engine on a simulated clock. It starts no monitor and needs no
elevation. `--verbose` is the part that teaches: it prints, for every process, each reason that
scored it and **which rule scored it**.

## 2. Write what the attacker does first

A scenario is a short trace of what the engine would be told. Three events: the desktop starts a
command prompt, which starts `vssadmin.exe`. Save as `$work\scenarios\my-first-rule.jsonl`:

```jsonl
{"#":"SYNTHESISED for docs/FIRST_RULE.md. A command prompt shrinks the shadow copy storage to almost nothing, so Windows deletes the copies: the step ransomware takes before it encrypts anything."}
{"meta":{"name":"my-first-rule","description":"A command prompt runs vssadmin to shrink the storage of the volume shadow copies, which deletes the copies that no longer fit. Ransomware does this before it encrypts. What to look at: the reason from shadow-storage-shrunk, and its description and false-positive notes when you open it.","start":"2026-06-01T10:00:00Z","expect":["rule:shadow-storage-shrunk:pid=4300","warn:pid=4300","technique:T1490"]}}
{"at":0,"kind":"ProcessStart","pid":1044,"parentPid":1004,"processName":"explorer.exe","imagePath":"C:\\Windows\\explorer.exe","commandLine":"C:\\Windows\\explorer.exe"}
{"at":1000,"kind":"ProcessStart","pid":4000,"parentPid":1044,"processName":"cmd.exe","imagePath":"C:\\Windows\\System32\\cmd.exe","commandLine":"cmd.exe"}
{"at":2500,"kind":"ProcessStart","pid":4300,"parentPid":4000,"processName":"vssadmin.exe","imagePath":"C:\\Windows\\System32\\vssadmin.exe","commandLine":"vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=401MB"}
```

Things worth noticing:

- **Every backslash is doubled** (`C:\\Windows`). JSON needs it. With a single backslash the line is
  skipped, and `--selftest` tells you which line and why instead of silently replaying nothing.
- `at` is milliseconds from `start`. The pids are made up, and a pid names a process only while it
  runs: Windows gives the number to a later process soon after, which is why a real log needs a
  time beside every pid.
- `expect` is what must be true afterwards. The three lines say: **your rule scored that process**
  (`rule:`), a verdict of warn or higher was raised for it, and a verdict cited ATT&CK technique
  T1490 (Inhibit System Recovery).

Run the self-test now, before the rule exists. You are looking at a gap:

```text
    my-first-rule.jsonl              FAIL (3 signals, 0 verdict(s))
        |     FAIL  rule:shadow-storage-shrunk:pid=4300 -- rule 'shadow-storage-shrunk' scored nothing for pid 4300 (rules that did score: none)
        | reasons: none scored any process
```

Nothing scored the process. That is not a bug in your scenario; it is the thing you are about to fix.
(Change the command line to `vssadmin.exe delete shadows /all /quiet` and run it again: now a shipped
rule scores it, and the failure names it. That is the gap and its neighbour, side by side.)

## 3. Write the rule

Files load in name order, and a `90-` name keeps yours after the shipped packs. Save as `$work\rules\90-my-first-rule.json`:

```json
{
  "name": "My first rules",
  "description": "Rules I wrote while following docs/FIRST_RULE.md.",
  "rules": [
    {
      "id": "shadow-storage-shrunk",
      "title": "Shadow copy storage resized from the command line",
      "description": "vssadmin was told to resize the storage that holds the volume shadow copies. Shrinking it makes Windows delete the copies that no longer fit, the same result as deleting them, and ransomware does it before it encrypts anything. Check what started it, how small the new size is, and whether files were renamed or rewritten next.",
      "severity": "high",
      "score": 50,
      "techniques": ["T1490"],
      "references": ["https://attack.mitre.org/techniques/T1490/"],
      "kinds": ["ProcessStart"],
      "detection": [
        {
          "all": [
            { "field": "processName", "op": "in", "values": ["vssadmin.exe"] },
            { "field": "commandLine", "op": "regex", "value": "(?i)resize\\s+shadowstorage" }
          ]
        }
      ],
      "falsePositives": [
        "An administrator giving the shadow copies more room, or less room on a disk that is filling up.",
        "A storage or backup script that sets the shadow copy storage size when it sets up a machine."
      ]
    }
  ]
}
```

What each part is for:

- `id` is how everything else refers to the rule: the alert, `rules shadow-storage-shrunk` in the
  console, and `rule:` in a scenario. Keep it unique and without spaces.
- `kinds` says which events to look at (here, a process starting). It also makes the rule cheap:
  every other kind of event skips it before any field is read.
- `detection` is a list of clauses and **any one matching fires the rule**. Inside a clause, every
  condition in `all` must hold. This one says: the program is `vssadmin.exe`, and its command line
  says `resize shadowstorage`. In the regular expression `\\s` is JSON for `\s`, a whitespace
  character.
- `score` is the points the rule adds. It scores; it does not convict. 50 here is a warning on
  its own under either monitoring profile (aggressive warns at 40, neutral at 50) and well short of
  the contain score, so something else has to agree before the process is contained.
- `techniques` carries ATT&CK ids into the alert and the Coverage tab.
- `description` and `falsePositives` are the two fields that teach. Write them for the analyst who
  meets this alert at 3 a.m. They are shown in the app, in step 7.

Run the self-test again. The rule count is one higher, `errors : none`, and your scenario passes:

```text
    my-first-rule.jsonl              PASS (3 signals, 1 verdict(s))
        |   pid 4300 vssadmin.exe  score 50
        |      +50  shadow-storage-shrunk                  Shadow copy storage resized from the command line [processName=vssadmin.exe; commandLine=vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=401MB]
```

If you get an error instead, it names the rule and what is wrong (a field that does not exist, a
regular expression that does not compile, a missing `id`). A bad rule is dropped and the rest still
load.

## 4. Prove it is your rule that fired

Rename `90-my-first-rule.json` to `90-my-first-rule.json.off` and run the self-test again. The
scenario fails on `rule:shadow-storage-shrunk` with the message from step 2. Rename it back.

That is why the scenario has a `rule:` line. The other two lines, `warn:` and `technique:`, only
look at verdicts and scores. If a shipped rule already scored the process, they would pass **with or
without your rule**, and you would never know. The example this project's README used to show, a
curl upload to a paste service, is exactly that case: two shipped rules already score it. Before you
trust a new rule, read the `--verbose` list for your scenario with the rule switched off: if the
process already has reasons, something covers it, and the interesting question is what your rule
adds.

## 5. Add the harmless look-alike

A rule is a bet that a pattern means harm. Test the bet against something harmless that looks the
same. An administrator giving the shadow copies more room sets their storage to a share of the disk,
with the very same command. Save as `$work\scenarios\my-first-rule-benign.jsonl`:

```jsonl
{"#":"SYNTHESISED for docs/FIRST_RULE.md. An administrator gives the shadow copies a fifth of the C: drive, which keeps more copies, not fewer, and must not be flagged."}
{"meta":{"name":"my-first-rule-benign","description":"An administrator sets the shadow copy storage of the C: drive to 20 percent of the disk, to keep more earlier versions of files. What to look at: the rule must stay quiet here.","start":"2026-06-01T11:00:00Z","expect":["no-rule:shadow-storage-shrunk","no-quarantine:pid=4301"]}}
{"at":0,"kind":"ProcessStart","pid":1044,"parentPid":1004,"processName":"explorer.exe","imagePath":"C:\\Windows\\explorer.exe","commandLine":"C:\\Windows\\explorer.exe"}
{"at":1000,"kind":"ProcessStart","pid":4000,"parentPid":1044,"processName":"cmd.exe","imagePath":"C:\\Windows\\System32\\cmd.exe","commandLine":"cmd.exe"}
{"at":2500,"kind":"ProcessStart","pid":4301,"parentPid":4000,"processName":"vssadmin.exe","imagePath":"C:\\Windows\\System32\\vssadmin.exe","commandLine":"vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=20%"}
```

`no-rule:` is the opposite of `rule:`: it passes only if the rule scored nothing. Run the self-test.
It fails, and says so:

```text
        |     FAIL  no-rule:shadow-storage-shrunk -- rule 'shadow-storage-shrunk' DID score for any process: Shadow copy storage resized from the command line [processName=vssadmin.exe; commandLine=vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=20%] (pid 4301, +50 points)
```

Your rule has a false positive, and you found it before anyone's laptop did.

## 6. Tighten it, and check both scenarios

An exclusion goes in `none`: if any condition there matches, the clause does not fire.
Change the clause in `90-my-first-rule.json` to:

```json
        {
          "all": [
            { "field": "processName", "op": "in", "values": ["vssadmin.exe"] },
            { "field": "commandLine", "op": "regex", "value": "(?i)resize\\s+shadowstorage" }
          ],
          "none": [
            { "field": "commandLine", "op": "regex", "value": "(?i)/maxsize=\\d+%" }
          ]
        }
```

Run the self-test. Both scenarios pass: the attack still fires the rule, and the administrator's
change does not.

Be honest about what you just did. You excluded one wording, and an attacker who knows the
exclusion walks straight past it: `/maxsize=1%` is a share of the disk too, and shrinks the storage
just as well. So does copying `vssadmin.exe` to another file name, or changing the storage through
WMI (`Win32_ShadowStorage`) from a script. A rule anchored on a program name is the weakest kind.
Writing down what it misses, in `falsePositives` and in your own notes, is part of the job.

## 7. See it in the app

The app reads rules and scenarios from beside itself, so copy your two files there. This needs an
elevated PowerShell, because the installed folder is protected:

```powershell
Copy-Item "$work\rules\90-my-first-rule.json" "$bruce\rules\detection\"
Copy-Item "$work\scenarios\my-first-rule.jsonl" "$bruce\Replay\scenarios\"
```

Close the app and open it again: it lists the scenarios once each time it starts, and reads the
rules each time you press **Replay selected scenario** or **Start monitoring**. On the set-up
screen pick **My first rule**, press **Replay selected scenario**, and read the banner: it is
the `description` from your scenario. On the Dashboard, select `vssadmin.exe`, find the reason
under **WHY IT FLAGGED** and click it. The paragraph that opens is the `description` you wrote, and
under it the `falsePositives` list. That is the whole point of writing them well.

The set-up page replays your scenario at a warn score of 40 and a contain score of 70, whatever your
configuration says: the same scores `--selftest` used in step 6 and the lessons use. Your rule scores
50 on its own, so `vssadmin.exe` is listed as a warning. **Start monitoring** is different: it uses
this PC's own scores, the ones in Settings or in `detection.warnThreshold` and
`detection.quarantineThreshold` in `bruce.config.json` (a new install warns at 50 and contains at 80).
There, a rule that scores 50 on its own is listed only while the warn score is not above 50. A Windows
event recording that you copy beside the scenarios (a `.evtx` file, a Sysmon `.xml` export, a `.json`
or a `.zip`) is replayed at this PC's scores too, as live monitoring is.

If the process is not listed in the replay, check that the scenario is in `Replay\scenarios` beside the
app and that you closed the app and opened it again after you copied it.

## 8. Where to go next

- **Another rule.** The six documents renamed to `.locked` in the `melted-dropper` replay add no
  points to anything: the built-in mass-rename check (`builtin-mass-rename`) starts at ten of the
  user's documents in a minute (`detection.massRenameMinFiles`). A rule on a `FileRename` whose
  `detail` (the new name) ends in `.locked` would catch those six in a replay. Before you are
  pleased, read the comment in `Monitoring/EtwMonitor.cs`: the kernel's rename event carries only
  the **old** name, so on a live machine that rule would not fire. Replay tests the rule's logic,
  not what the monitors report, and finding that gap is as valuable as writing the rule. (The
  built-in check knows it: on a live machine it learns the new extension when the program opens the
  renamed file, or counts the same ransom note left in each folder.)
- **A rule someone already wrote, in Sigma.** BruceEDR also reads Sigma rules, the YAML format
  detection engineers share, from `rules\sigma`. Each is translated into a rule like the one you
  wrote, or left out with the reason when it cannot be matched exactly.
  `BruceEDR.exe --sigma-report <folder>` shows which would load; the
  [Sigma rules section of DETECTION_LAB.md](DETECTION_LAB.md#sigma-rules) lists the fields, the
  modifiers and the level-to-score table.
- **A program containment should leave alone.** A safe-process list is a JSON file in
  `safe-processes\` naming a program by full path; see
  [`safe-processes/README.md`](../safe-processes/README.md). After you edit one, stop monitoring and
  start again in the app (or restart the service); the log line
  `safe processes: N program(s) that containment leaves alone when Windows started them` confirms it
  was read.
- **Contribute it.** A rule, a scenario that fails without it, and a benign scenario that passes
  with it is the best contribution the project can get. Put the scenarios in `Replay/scenarios/`,
  the rule in a pack under `rules/detection/`, and run `tools\verify.ps1` before you open a pull
  request.
