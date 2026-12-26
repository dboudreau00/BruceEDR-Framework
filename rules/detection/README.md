# Writing BruceEDR detection rules

Detection rules are plain JSON. You do not need to build the project, write C#, or
understand the engine internals to add one: write the file, drop it in the
`rules/detection` folder **beside the program that will run it**, and `reload` in the analyst
console (the desktop app reads the rules again when you press Start monitoring or replay a
scenario). "This directory" is only the live one in an installed copy
(`C:\Program Files\BruceEDR\rules\detection`); in a source build the program reads the copy the
build made under `bin\`, so editing the repository file changes nothing until you build again.
To try a rule without touching either, keep it in a scratch folder and run
`BruceEDR.exe --selftest --rules <folder> --scenarios <folder>`.

**Where the running agent reads rules from.** A rule pack is policy: it adds detections, and a negative score lets a program
through. The agent that monitors (the service, `--console` and the desktop app's Start) therefore loads packs only from a place
no standard user can write. The packs under the install folder are covered by the check that refuses to monitor from a folder
a standard user can write. If `detection.rulesPath` names another folder, each pack file in it is checked, as Sigma rules are:
a file a standard user can change is not loaded, and the log says which file and why. `BruceEDR.exe --doctor` reports such a
folder as a problem. Replay, the Detection lab and `--selftest` read any folder you give them, because they act on nothing.

This is deliberate. The hardcoded C# rules in `Detection/DetectionEngine.cs` cover the
classic infostealer and RAT chains, but the interesting detections are the ones *you* need
for the threats *you* see. Those should not require a pull request against the engine.

```bash
# validate every rule pack and replay the detection scenarios — no admin needed
BruceEDR.exe --selftest
```

---

## The shape of a rule pack

A pack is one JSON file: a name, a description, and an array of rules. Files load in
filename order, which is why the shipped ones are numbered.

```json
{
  "name": "My detections",
  "description": "Rules for the tooling my org actually runs.",
  "rules": [
    {
      "id": "curl-to-paste-site",
      "title": "curl.exe uploading to a paste service",
      "description": "curl.exe was launched with a paste-site URL. Legitimate use exists but is rare on a workstation; treat as exfiltration until shown otherwise.",
      "author": "you@example.com",
      "severity": "high",
      "score": 40,
      "techniques": ["T1567", "T1105"],
      "references": ["https://attack.mitre.org/techniques/T1567/"],
      "enabled": true,
      "oncePerProcess": true,
      "kinds": ["ProcessStart"],
      "detection": [
        {
          "all": [
            { "field": "processName", "op": "equals", "value": "curl.exe" },
            { "field": "commandLine", "op": "regex", "value": "(pastebin|hastebin|termbin|transfer\\.sh)" }
          ],
          "none": [
            { "field": "commandLine", "op": "contains", "value": "--our-approved-uploader" }
          ]
        }
      ],
      "falsePositives": [
        "Developers pasting build logs by hand.",
        "CI agents that publish artifacts through a paste-like service."
      ]
    }
  ]
}
```

A single rule object, or a bare array of rule objects, is accepted too — the wrapper is
only for tidiness.

This example shows every field. Do not ship it as your first rule: shipped rules already score a
curl upload to a paste service, so it would pass every test without ever having been needed. For
a first rule that nothing shipped covers, written and proved step by step, follow
[`docs/FIRST_RULE.md`](../../docs/FIRST_RULE.md).

### Fields on a rule

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique, kebab-case. Appears in every alert and in `rules <id>`. |
| `title` | yes | One line an analyst reads at 3 a.m. |
| `description` | recommended | What it means and what to pivot on next. |
| `author` | no | Who to ask about it. |
| `severity` | no | `informational` \| `low` \| `medium` \| `high` \| `critical`. Presentation only — `score` drives the verdict. |
| `score` | yes | Points added when the rule fires. A rule without one loads, counts 0 points and is named in a note. **May be negative**: that is how you write an allowlist rule. |
| `techniques` | recommended | MITRE ATT&CK ids. They flow into the alert, the ECS/OCSF output and the `attack` coverage view. |
| `references` | no | URLs. |
| `enabled` | no | Defaults to `true`. |
| `oncePerProcess` | no | Defaults to `false`: the rule counts again for each new file, address, name or value, three times at most, so a 40-point rule can reach 120 and contain a program on its own. Set it to `true` unless a repeat really is more evidence. |
| `undiscounted` | no | Defaults to `false`. When `true`, the points this rule adds are never reduced by the trusted-signer discount (see [Rules the trusted-signer discount does not touch](#rules-the-trusted-signer-discount-does-not-touch)). For a rule whose match is explicit abuse only. |
| `kinds` | no | Signal kinds this rule applies to. Empty means all. Restricting it is a large performance win. |
| `detection` | yes | Array of clauses. The rule fires if **any** clause matches (OR of ANDs). |
| `falsePositives` | yes in review | Be honest and specific. A rule with no known false positives has usually not been tested. |

### Clauses

Each clause has `all` (every condition must be true) and optionally `none` (no condition
may be true).

```json
{ "all": [ ... ], "none": [ ... ] }
```

### Fields you can match on

| Field | Available on |
| --- | --- |
| `kind` | every signal (`ProcessStart`, `FileCreate`, `NetworkConnect`, `DnsQuery`, `RegistryWrite`, `ProcessAccess`, `ScriptContent`, `NamedPipe`, `ImageLoad`, `ProcessStop`, `KernelRefusal`, `FileDelete`, `FileRename`, `MemoryMatch`). No monitor of a live agent sends `NamedPipe` or `MemoryMatch`, and `KernelRefusal` needs the optional driver. |
| `pid`, `parentPid`, `targetPid` | every signal |
| `processName`, `imagePath`, `commandLine` | process-attributed signals |
| `filePath`, `fileName`, `fileExtension` | `FileCreate`, `FileDelete`, `FileRename`, `ImageLoad`. On a signal with no file, `fileName` and `fileExtension` are those of the program itself. |
| `remoteAddress`, `remotePort` | `NetworkConnect` |
| `domain` | `DnsQuery` |
| `registryKey`, `registryValue` | `RegistryWrite` |
| `registryTarget` | `RegistryWrite`. The same key as Sysmon writes it: `ControlSet001` (any number) is `CurrentControlSet`, and a write to a key's unnamed value ends in `\(Default)`. Translated Sigma rules use it. |
| `pipeName` | `NamedPipe` |
| `scriptText` | `ScriptContent` (AMSI) |
| `desiredAccess` | `ProcessAccess` |
| `detail`, `primaryTarget` | every signal; empty when the signal has nothing to say there |
| `user` | only in a replay: a recording or an imported Windows event log can name the account, and no live monitor fills it. A rule on `user` replays and never fires on a running agent. |
| `parentName` | resolved from the process tree |
| `ancestry` | every ancestor process name, nearest first |
| `score` | the process's current score, for staged rules |
| `trusted` | `true` only once the process has reached the warn line and its signer turned out to be on your trusted-publisher list: the signer is not looked up before that, so on a first match this is `false` for every program. To leave signed programs out of a rule use `signedProgram` or `installedProgram`, which ask at once. |
| `platform` | The Windows component the process verifiably is (`wmiprvse.exe`, `msmpeng.exe`, `svchost.exe`, `system`, ...), or empty. Set only when the image sits at that component's own location in a folder no standard user can write, so unlike `processName` it cannot be had by renaming a file. Use it in a `none` list instead of a process name. One name is narrower than the others: `msiexec.exe` is set only for the Windows Installer's own service instance, which Windows runs as `msiexec.exe /V`: the genuine file, under a service account, started by the real `services.exe`, with exactly that command line. The `msiexec.exe` a user starts, a copy of it, and msiexec run as SYSTEM any other way leave `platform` empty, and msiexec stays a program that runs whatever it is given (see `signedProgram`). Only the two LSASS rules use that name. The servicing programs (`trustedinstaller.exe`, `tiworker.exe`) and Defender's signature client (`mpcmdrun.exe`) are in the list as well, each only as the genuine file at its own place under a service account (see "Registry rules and what Windows writes itself"). |
| `ownStore` | `true` when the monitoring profile is **neutral** and the file is under an AppData or ProgramData folder named after the process itself (or after the folder it is installed in), such as `Example Bot.exe` reading `AppData\Roaming\Example Bot\Network\Cookies`; otherwise `false`. Under both profiles it is also `true` for a program's own WebView data and for a signed program reading the store that belongs to it where it is installed. The neutral profile's part goes by name, so it is not proof of identity; a replay has only that part. It is `false` for an unsigned browser (a Chromium build) reading its own profile: the engine counts the rules about credential stores for that one profile up to the warn score only. DNS and connection rules, `bulk-document-copy-to-staging` and the look of the program file add their own points beside that; any other rule that counts, and also `webhook-messaging-c2`, `tor-onion-resolution` and an indicator match, makes the profile count in full. Use it in a `none` list on rules about browser and chat-app stores, where the owner reading its own data is the false positive. |
| `browser` | `true` when the process is a web browser at work: a known browser program (Chrome, Edge, Firefox, Brave, Opera, Vivaldi and a few more) that is signed and installed where only administrators write, or whose valid signature names that browser's own vendor (a per-user Chrome signed by Google). A program that only has a browser's name is not one. Use it in a `none` list on rules about domains a person visits on purpose, where a script or a downloader fetching from them is the signal and a browser visiting them is not, and on rules that read any program's command line for words: Windows puts a clicked link there. It is `false` for such a rule when the command line has a switch that makes the browser start another program (one that ends in `-launcher=` or `-cmd-prefix=`, such as `--gpu-launcher=`). |
| `signedProgram` | `true` when a valid Authenticode signature covers the image, from any publisher, and the program is not a shell, script engine, interpreter or proxy program (PowerShell, cmd, the Windows script hosts, rundll32, msiexec, Python and the rest of the shared host list). Those are signed too, but they run whatever they are given, so this is never `true` for them. |
| `installedProgram` | `true` when the program is signed and installed where only administrators can write (Program Files, System32), or Windows runs it protected, and it is not a shell, script engine, interpreter or proxy program. This is what security, backup, monitoring and overlay software is. |
| `parentPath` | The full image path of the program that started this one, as the process tree knows it, or empty when that cannot be told: no parent was seen, its process id now belongs to another process, or, on a live machine, it has already exited. A live process start names only the file, so the path is read from the running parent itself the first time a rule asks; a replay carries the full path in the start. On `notEquals`, `notIn` and `notExists` an unknown parent matches, so an exception written that way never covers one. `parentName` is the parent's file name as before; this is where it runs from. |
| `parentSigned` | `true` when a valid Authenticode signature covers the parent's file and the parent is not a shell, script engine, interpreter or proxy program (the same test as `signedProgram`, for the parent). `false` when it is not, when the parent cannot be told, and when it has already exited: a signature is the file's, and a parent that has gone cannot be asked. |
| `parentInstalled` | `true` when the parent is signed and installed where only administrators can write, or Windows runs it protected, and it is not a shell, script engine, interpreter or proxy program (the same test as `installedProgram`, for the parent). `false` when it is not, when the parent cannot be told, and when it has already exited. |

`primaryTarget` is whichever path-like field the signal actually carries, so one rule can
cover files, registry keys, pipes and domains at once.

> **`imagePath` on a live process start is read from the process.** The kernel's start event names only the file
> (`svchost.exe`), not its folder. When a rule asks for `imagePath` and the signal carries a bare name, the engine reads
> the full path from the process itself, once, while the process exists. A process that had already exited has no path,
> so a rule that judges a folder (a `none` list of paths, or a negative match such as "not under C:\Windows\System32")
> must also require a full path (`^[a-z]:\\`), or it reads a bare name as "the wrong folder". Replays and recordings
> carry full paths, so only a live run shows the difference.

> **A replay cannot read a signature.** The self-test, the Detection lab and a replay file give the engine no way to open an
> image, so there `signedProgram`, `installedProgram`, `parentSigned`, `parentInstalled` and `browser` are all `false`, `platform` is
> empty, and no publisher is trusted. A rule that is quiet only for a signed parent fires for every parent in a replay, the genuine one included:
> what a replay can show is that nothing else is covered. Only a live engine reads signatures, so test the quiet half of a
> rule like that on a live machine.

> **`NamedPipe` has no live producer.** No shipped monitor emits it; it exists for replay
> traces and tests, and the builtin named-pipe C2 heuristic is dead on a running agent.
> A rule written against `pipeName` will validate and replay, but never fire live until a
> pipe monitor exists. Prefer `NetworkConnect`/`DnsQuery` for C2 on a live host.
>
> **`KernelRefusal`** is the minifilter refusing a process a guarded credential store. `filePath` is
> the path it was refused, `processName` and `imagePath` name the requester, and `detail` is
> `operation:store`, for example `open:chrome` (operation: open, reopen, rename or link; the store is
> empty when the driver refused a name it could not resolve). The builtin rule already scores it,
> so a pack rule is for tuning, not for detecting.
>
> **`detail` on `ProcessAccess`** is `open-process:<target image>:<rights>` (or
> `open-thread:` / `terminate:`). The target image name is resolved by the engine, so
> `detail regex (?i)lsass\.exe` works on live telemetry. `desiredAccess` expands
> `MAXIMUM_ALLOWED` / `GENERIC_*` to the specific rights they imply. Opening a thread is reported only
> when the rights asked for let the caller run code in that process, and then as `PROCESS_CREATE_THREAD`.

### A narrow exception on the parent

A `none` condition excludes on its own, so an exception that must hold on several facts at once (this parent, in this
folder, with its signature intact) cannot be one `none` list. Write it the other way round: one clause for each fact that
must fail. A rule fires when any clause matches, so it is quiet only for a signal that passes all of them. This rule flags
`systeminfo.exe` unless the approved agent started it, from its installed path, with its signature intact. A signed copy of
the agent in another folder, an unsigned file at the approved path, any other program, and a parent nobody could name (it
had exited, or was never seen) are all flagged.

```json
{
  "id": "inventory-command-outside-the-approved-agent",
  "title": "System inventory command not started by the approved agent",
  "description": "systeminfo.exe lists the machine's details. The approved inventory agent runs it all day; anything else that does is looking around.",
  "severity": "medium",
  "score": 30,
  "techniques": ["T1082"],
  "kinds": ["ProcessStart"],
  "detection": [
    {
      "all": [
        { "field": "processName", "op": "equals", "value": "systeminfo.exe" },
        { "field": "parentPath", "op": "notEquals", "value": "C:\\Program Files\\Contoso\\Agent\\agent.exe" }
      ]
    },
    {
      "all": [
        { "field": "processName", "op": "equals", "value": "systeminfo.exe" },
        { "field": "parentSigned", "op": "notEquals", "value": "true" }
      ]
    }
  ],
  "falsePositives": ["Administrators running systeminfo by hand, which this rule is meant to show."]
}
```

The rule asks the parent, not the program that matched. The points still land on the process that matched (here
`systeminfo.exe`); the parent chain is not scored for a rule.

### Operators

| `op` | Notes |
| --- | --- |
| `equals`, `notEquals` | Case-insensitive by default. |
| `contains`, `notContains` | Substring. |
| `startsWith`, `endsWith` | |
| `regex` | .NET syntax, compiled once, 25 ms match timeout. A timeout skips the rule for that signal; it never throws. The log names the rule and the pattern (once, then again after ten quiet minutes), and the console's `rules` list counts the skipped signals. `%win%` in a pattern stands for the folder Windows is in on this PC (and for `C:\Windows`, which a recording names): use it to leave out Windows' own programs, never `[a-z]:\\windows`, because a standard user can create that folder on a data drive. |
| `in`, `notIn` | Use `values` (an array) instead of `value`. |
| `greaterThan`, `lessThan` | Numeric. Use for `remotePort`, `score`, `desiredAccess`. |
| `exists`, `notExists` | Field is present and non-empty. |
| `cidrIn` | `remoteAddress` inside a CIDR range. IPv4 and IPv6. |

Set `"caseSensitive": true` on a condition when case actually matters.

Short aliases are accepted so a rule reads naturally whichever dialect you came from:
`eq`/`is`, `ne`/`neq`/`isNot`, `has`, `matches`/`re`, `anyOf`, `noneOf`, `gt`, `lt`,
`missing`, `cidr`.

---

## Rules that lower the score

A negative `score` suppresses noise without disabling detection elsewhere. This is almost
always better than deleting a rule, because the evidence still shows up in the alert
reasoning:

```json
{
  "id": "allow-our-backup-agent",
  "title": "Approved backup agent archiving to the staging share",
  "score": -60,
  "oncePerProcess": true,
  "kinds": ["FileCreate"],
  "detection": [{
    "all": [
      { "field": "processName", "op": "equals", "value": "backup-agent.exe" },
      { "field": "imagePath",  "op": "startsWith", "value": "C:\\Program Files\\Contoso\\" }
    ]
  }],
  "falsePositives": ["None known — but this rule is a suppression, so audit it periodically."]
}
```

Pin the publisher thumbprint in `bruce.config.json` too. A rule keyed on a filename alone
is trivially spoofed by dropping a binary with that name.

---

## Rules the trusted-signer discount does not touch

When the publisher that signed a process is on your trusted list (Microsoft is, on a new install), BruceEDR takes the
trusted-signer discount (30 points by default) off the verdict for that process. That is right for the many ordinary
things a signed program does, and wrong for a rule whose match is the abuse itself: a valid signature of the tool is no
evidence that this use is innocent. `mshta.exe` is signed by Microsoft when it fetches a remote payload, and a Microsoft
program copied to a user folder and renamed `conhost.exe` is still signed.

Mark such a rule `"undiscounted": true` and the points it adds stay in the verdict score, whoever signed the program.
Everything else the process did is discounted as before. The shipped rules marked this way are
`system-process-name-masquerade`, `certutil-arguments-on-a-renamed-program`, `mshta-remote-payload`,
`regsvr32-remote-scriptlet`, `certutil-remote-download`, `wmic-remote-xsl-script`, `powershell-download-cradle`,
`amsi-bypass-attempt`, `uac-bypass-auto-elevate-hijack`, `lsass-handle-with-vm-read`, `ntds-database-access`,
`ifeo-debugger-write` and `winlogon-hook-write`. The recovery-inhibit rules (technique T1490) get the same
treatment from the engine itself, by technique.

Do not mark a rule that management software trips in its ordinary work (an encoded PowerShell command, a scheduled task,
a Run value, a build): an administrator's signed tool would then warn on every run, and the discount exists to stop that.
A rule whose score is 0 or less adds nothing to keep, and the loader notes it.

---

## Registry rules and what Windows writes itself

Registry value writes reach the rules live. A clean PC makes some of them without anyone installing anything: Windows
servicing (TrustedInstaller and its worker, TiWorker) registers services and autostart entries when it installs an update,
the services host applies Group Policy and device-management settings, the service control manager writes the keys of a
service for whoever created it, and Defender keeps its own state and updates its signatures through MpCmdRun.

A verified Windows component, the genuine file at its own place, started the way Windows starts it (the `platform` field),
is not scored for the part of the registry it writes as part of that work:

| Check | `platform` values it does not score |
|---|---|
| `service-imagepath-write`, and the built-in check of a service's ImagePath | `services.exe`, `tiworker.exe`, `trustedinstaller.exe` |
| `run-key-write`, and the built-in check of a Run value | `tiworker.exe`, `trustedinstaller.exe`; for the policy key `Policies\Explorer\Run` and a moved Startup folder (`User Shell Folders`), which Group Policy writes, also `svchost.exe`. The built-in check knows the Startup folder only under `Shell Folders`. |
| the built-in check of Defender's and the system's policy keys | `svchost.exe`, `msmpeng.exe`, `nissrv.exe`, `mpcmdrun.exe`, `tiworker.exe`, `trustedinstaller.exe` |

A rule names the verified component with the `platform` field in a `none` list, never with a process name: a process name is
what a copy of a file has too. A few shipped rules still list names, so that a replay, where `platform` is empty, stays quiet for
Windows' own programs; there a second clause scores the same name when its full path is outside the Windows folders. `bulk-document-copy-to-staging`
does the same for Office, Adobe's readers and the browsers, which may also run from `C:\Program Files` or, with a valid
signature, from anywhere. One name has no such clause: `svchost.exe` in `scheduled-task-xml-drop`. What stays scored, and why:

- A shell, a script engine, `reg.exe` and the other programs that write whatever they are handed, an unsigned program, and a
  program in a folder a standard user can write. The Windows Installer is one of them (`msiexec.exe` is not a platform
  component), so an install that writes a Run value or a service key itself scores, below the warn line on its own.
- The Image File Execution Options, Winlogon and AppInit_DLLs rules: Windows does not write those in its ordinary work. The
  per-user COM rule already leaves a signed program alone.
- A path added to Defender's exclusions, whoever writes it: Windows' own components are not let off for this one. The
  exception is a process Windows runs protected, which is never scored for anything, and Defender's engine (`MsMpEng.exe`)
  usually is one. It writes the exclusion for whoever asked, so on such a PC the registry write scores nothing, and what
  reports an exclusion is the command or script that asked for it (`Add-MpPreference`, `Set-MpPreference`, the WMI class). The log
  has one WARN line for each entry added, whoever wrote it, with no points.
- `uac-bypass-auto-elevate-hijack` leaves out the machine-wide Classes key (HKLM). Writing it takes administrator rights, so
  it is no bypass; the bypass is the copy in a user's own hive.

---

## Validation

`--selftest` and startup both validate every rule. These are **blocking** errors — the rule
is dropped and the rest of the pack still loads:

- missing or duplicate `id`, or an `id` with a space or a line break in it
- no `title`
- a `severity` that is not one of the five in the table above
- an unknown signal kind in `kinds`
- no `detection` clauses, or a clause without any `all` condition (a clause of only `none` would match every signal)
- unknown `field` or `op`, or a condition without one
- a `regex` that is empty or does not compile
- `contains`/`notContains`/`startsWith`/`endsWith` with an empty `value`
- `in`/`notIn` with an empty `values` array
- `cidrIn` with an address range that is not valid, or with none
- `greaterThan`/`lessThan` with a `value` that is not a number
- a rule that would fire on every signal: a `regex` that matches any text (`.*`, `|`, `^`,
  `(?:)`), or `equals`/`notEquals` with no `value` (usually a mistyped key)
- a `score` that is not a whole number from -100 to 100 (`"abc"`, `50.5`, `1e2`, `null`), or an
  `enabled`/`oncePerProcess`/`undiscounted`/`caseSensitive` that is not `true` or `false`
- `detection` written twice in one rule, or `all` or `none` twice in one clause: only one of the two would be used, and
  without the first `none` list the rule would fire on what that list leaves out

A rejected rule is a warning in the event feed that names the file, the rule id and the reason,
and the dashboard's rule count shows how many were rejected.

An ATT&CK id that this build's catalogue does not recognise is reported as a **note**, not
an error — new technique ids appear faster than the bundled table, and a rule should not be
disabled for being current. So is a field the loader does not read (`scoree`, `caseSensitve`),
with the nearest name it does read, any other field written twice, a rule without a `score`, `%win%` with any operator but `regex`
(there it is plain text), and a clause made only of negative conditions
(`notEquals`, `notContains`, `notIn`, `notExists`), which matches nearly every signal.

---

## Testing a rule before you ship it

Do not test detections by running malware. Write a scenario instead:
`Replay/scenarios/*.jsonl` is a JSON-Lines trace of signals with a simulated clock, replayed
through a real detection engine in milliseconds. See
[`Replay/scenarios/README.md`](../../Replay/scenarios/README.md) for the format.

```bash
BruceEDR.exe --selftest                       # validates rules + replays every scenario
BruceEDR.exe --selftest --verbose             # ...and prints every reason with the rule that scored it
```

Read the `--verbose` list for your scenario **before** you trust a pass. Verdict, score and
technique expectations hold as soon as any rule scores the process, so a scenario can pass with
or without the rule you wrote. Assert the rule itself with `rule:<id>` in the scenario's `expect`
list (and `no-rule:<id>` in a benign scenario). To test in a scratch folder instead of the one the
program reads, add `--rules <folder> --scenarios <folder>`; copy the shipped packs into the rules
folder so your rule runs beside them. The whole loop is written out in
[`docs/FIRST_RULE.md`](../../docs/FIRST_RULE.md).

From inside the running agent:

```
bruce> rules curl-to-paste-site      # confirm it loaded and read it back
bruce> replay Replay/scenarios/my-new-case.jsonl
bruce> reload                        # after editing the JSON
```

**Every rule contribution should come with a scenario**, and ideally with an addition to
`benign-developer-day.jsonl` proving the rule does not fire on ordinary work. That benign
trace is the project's false-positive regression guard and it matters as much as the
malicious ones.

---

## Style guide for contributed rules

1. **Score conservatively.** A new install warns at 50 and contains at 80 (the config key is still called
   `quarantineThreshold`), and a contain verdict suspends a live process in enforce mode. A
   single rule scoring 80 or more is asserting "this alone justifies freezing a
   process on someone's machine". Very few things do. Prefer several 20–45 point rules that
   have to combine.
2. **Restrict `kinds`.** A rule with no `kinds` is evaluated against every signal on a busy
   host — that is a lot of wasted regex.
3. **Prefer `in` over many `regex` alternations.** It is a hash lookup rather than a scan.
4. **Anchor on behaviour, not on names.** `processName == "mimikatz.exe"` catches nobody who
   matters. The handle-access pattern behind it catches the technique.
5. **Write the false positives down.** If you cannot think of one, you have not run the rule
   on a real fleet yet — say that in the field.
6. **Say what to do next** in `description`. An alert nobody can action is noise with extra
   steps.
