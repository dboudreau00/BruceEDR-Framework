# Asking the installed antivirus

BruceEDR watches what programs do. An antivirus knows what files are. This page is about the part of
BruceEDR that puts the two together: when a process earns a verdict, BruceEDR asks the antivirus that
is already on the machine about the program's file and writes the answer on the incident. It is
called the **second opinion**, and the settings live under `integrations.scan` in `bruce.config.json`.
The **AvBridge** companion does the asking (the installer selects it; on an older install add it with
Apps > BruceEDR > Modify), so without it nothing is scanned and the app says so.

It works with whatever product is installed. BruceEDR does not replace it, does not switch any part
of it off, and never adds an exclusion to it.

## What happens, step by step

1. A process reaches the warn score (or the contain score). The verdict is raised and handled exactly
   as before. Nothing below can delay it: containment never waits for a scan.
2. On a thread of its own, BruceEDR reads the process's program file (read only, at most
   `maxFileBytes`) and works out its SHA-256.
3. If that exact file content was scanned a moment ago, the earlier answer is used. A detection is
   remembered while the agent runs; a clean answer is asked again after an hour, because antivirus
   definitions change.
4. Otherwise each scanner that is switched on is asked in turn: AMSI, then Microsoft Defender's
   command line tool, then any scanner you configured.
5. One event goes to every sink (the event feed, `incidents.jsonl`, syslog, the webhook, the audit
   log) with the incident id, the file, its hash and every scanner's answer. Its trigger is
   `Antivirus detection`, `Antivirus scan` (nothing detected) or `Antivirus scan not done`.
6. If any scanner **detected** the file, `detectedScore` points (default 50) are added to that process,
   once, with the reason "Antivirus second opinion: ...". That can lift a warning to the contain
   score, and then the playbook runs as for any other verdict.
7. If every scanner says **clean**, nothing is subtracted. A clean scan is not proof that a file is
   harmless. It only says these scanners do not know the file as malicious today.

Each process is asked about once. A file that cannot be read, is larger than `maxFileBytes`, or has
no full path yet is reported as not scanned, with the reason.

## The answers

Every scanner gives one of four answers, and the same four are used everywhere (the event, the
command line, the code):

| Answer | Meaning |
| --- | --- |
| Clean | The scanner looked at the file and found nothing. |
| Detected | The scanner calls the file malicious and gives its name for it. |
| Not scanned | The scanner did not look, and says why: switched off, not installed, no provider registered, file too large, timed out, the scanner program was refused. |
| Error | The scanner ran and failed, or answered with something that is neither clean nor a detection. |

One detection is enough: a clean answer from another scanner does not cancel it.

## The three kinds of scanner

### AMSI: whichever antivirus is registered

The Antimalware Scan Interface is the Windows interface through which an application asks "the"
antivirus about content, whichever product that is. PowerShell and Office use it for scripts and
macros. BruceEDR uses it for the bytes of a program file: `AmsiInitialize`, `AmsiOpenSession`,
`AmsiScanBuffer`, then it closes everything again.

- **Vendor neutral.** Microsoft Defender registers an AMSI provider, and so do most third-party
  products while their real-time protection is on. BruceEDR does not know or care which one answers.
  The scanner's detail line lists the registered providers by name.
- **No provider, no answer.** If no product on the machine is registered with AMSI, the answer is
  "not scanned: no AMSI provider is registered on this machine". If the provider fails, the answer is
  "not scanned" with the Windows error number.
- **No threat name.** AMSI returns a number, not a name. A detection is shown as
  `malware (AMSI result 32768)`. Ask the product itself, or Defender's command line below, for a name.
- **Time limit.** `AmsiScanBuffer` cannot be cancelled. BruceEDR waits `timeoutSeconds` and then gives
  up on the answer. While that one call is still out, later AMSI scans are answered "not scanned"
  rather than stacked behind it.
- **The provider runs inside BruceEDR's process.** That is how AMSI works for every application: the
  antivirus vendor's provider DLL is loaded into the process that asks.

### Microsoft Defender's command line tool

Where Microsoft Defender Antivirus is installed, BruceEDR can ask it directly with the documented
tool `MpCmdRun.exe`:

```
MpCmdRun.exe -Scan -ScanType 3 -File <the file> -DisableRemediation
```

`-ScanType 3` is a custom scan of one file. `-DisableRemediation` is what makes it a question and
not an action: Defender applies no action to the file, writes no event of its own and shows nothing
in the Windows Security app. The detection appears only in the tool's output, which BruceEDR reads.

- **Where the tool comes from.** The newest version folder under
  `%ProgramData%\Microsoft\Windows Defender\Platform`, or `%ProgramFiles%\Windows Defender` when
  there is no platform folder. Never from `PATH`.
- **Exit codes.** 0 means nothing was found. 2 means "found and not remediated" *or* a scan error,
  so BruceEDR reports a detection only when the output names the threat (the `Threat :` line).
  Exit code 2 without a threat is reported as an error, never as a detection and never as clean.
- **Defender not running.** Beside a third-party antivirus, Defender usually switches itself off.
  The tool then fails with `0x800106BA` and the answer is "not scanned: the Microsoft Defender
  Antivirus service is not running". That is normal; AMSI still reaches the product that is active.
- **It gives names.** A Defender detection carries Defender's threat name, for example
  `Trojan:Win32/Example.A`.

### Scanners you configure (ClamAV and others)

Any on-demand scanner that takes a file on its command line and answers with an exit code can be
added to `integrations.scan.scanners`. The list is empty by default.

```json
"integrations": {
  "scan": {
    "secondOpinion": "onVerdict",
    "useAmsi": true,
    "useDefender": true,
    "maxFileBytes": 33554432,
    "timeoutSeconds": 20,
    "detectedScore": 50,
    "scanners": [
      {
        "name": "ClamAV",
        "path": "C:\\Program Files\\ClamAV\\clamscan.exe",
        "arguments": [ "--no-summary", "{file}" ],
        "detectedExitCodes": [ 1 ],
        "cleanExitCodes": [ 0 ],
        "timeoutSeconds": 120,
        "enabled": true
      }
    ]
  }
}
```

| Field | Meaning |
| --- | --- |
| `name` | What the answer is filed under. Letters, digits, space, dot, dash, underscore; at most 40 characters; not `AMSI` or `Microsoft Defender`. |
| `path` | The scanner's `.exe` by full path on a local fixed drive. It is never looked up in `PATH`. Scripts and batch files are not accepted. |
| `arguments` | One entry per argument. `{file}` becomes the full path of the file to scan and must appear at least once. |
| `detectedExitCodes` | Exit codes that mean "malicious". At least one. |
| `cleanExitCodes` | Exit codes that mean "nothing found". At least one, and none that is also a detected code. |
| `timeoutSeconds` | Seconds before the scanner and everything it started are ended. Leave it out to use `integrations.scan.timeoutSeconds`. |
| `enabled` | `true` to use the entry. An entry without it is not used. |

An exit code in neither list is an **error**, not clean. For `clamscan.exe` the codes are 0 (no virus
found), 1 (virus found) and 2 (an error); loading its signature database takes a while on every
start, so give it a long timeout or use `clamdscan.exe` with the ClamAV service running. When the
scanner's output has a line in ClamAV's form, `path: Name FOUND`, that name is used as the threat
name; otherwise the detection is named after the exit code. No pattern from the config is ever run
against the output.

A second example, for a scanner that takes the file as a named option:

```json
{
  "name": "Example scanner",
  "path": "C:\\Program Files\\Example AV\\scan.exe",
  "arguments": [ "/quiet", "/file={file}" ],
  "detectedExitCodes": [ 3, 4 ],
  "cleanExitCodes": [ 0 ],
  "enabled": true
}
```

#### What is checked before a scanner program starts

A scanner started by the BruceEDR service runs as SYSTEM, so the program must be one that only an
administrator could have put there. Before **every** start, for your scanners and for `MpCmdRun.exe`
alike:

- the file exists, on a local fixed drive, with no junction or symbolic link anywhere on its path;
- nobody but SYSTEM, Administrators or TrustedInstaller owns it or can change it, the folder it is
  in, or any folder above it;
- it is opened and held against writers for as long as it runs.

If a check fails the scanner is **not started** and the answer is "not scanned" with the reason.
`C:\Program Files\...` passes on a normal install. A scanner unpacked into a folder under your user
profile, `C:\Tools` or `C:\Temp` usually does not, because standard users can write there: move it
under `Program Files`.

The program is started directly, never through `cmd.exe` or PowerShell. Each argument is passed as
its own argument, so a file name with spaces or quotes cannot turn into extra options. It gets a
fresh environment, no window and no handle of the agent's, and runs inside a job object that ends it
and everything it started at the timeout.

BruceEDR also refuses to start any configured scanner from a config file that a standard user can
change. The service already refuses to start on such a file at all; `BruceEDR.exe --scan` leaves
your scanners out and says so.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `secondOpinion` | `onVerdict` | `onVerdict` scans a process's program file when it reaches a verdict. `off` scans nothing by itself; the playbook action and `--scan` still work. A word that is neither is treated as `off` and reported. |
| `useAmsi` | `true` | Ask the registered AMSI provider. |
| `useDefender` | `true` | Ask Microsoft Defender through `MpCmdRun.exe`. No effect where Defender is not installed. |
| `maxFileBytes` | `33554432` (32 MiB) | A larger file is not scanned by any scanner. 4096 to 268435456. |
| `timeoutSeconds` | `20` | How long one scanner may take for one file. 1 to 600. |
| `detectedScore` | `50` | Points added once to a process whose file is detected. 0 to 100; 0 records the answer and adds nothing. |
| `scanners` | `[]` | Your own command line scanners, at most 8. |

The section reloads with the rest of the config: save the file and the next scan uses the new
settings. A setting that cannot be used is replaced by a safe one and reported at start-up and by
`BruceEDR.exe --selftest`; a scanner entry with a mistake is switched off, never guessed at.

## The playbook action `ScanWithAntivirus`

A playbook rule can order the same scan by name, for example to scan only what a rule matched while
`secondOpinion` is `off`:

```json
{
  "rules": [
    {
      "name": "scan-what-we-contain",
      "minScore": 70,
      "actions": [ "Log", "Suspend", "ScanWithAntivirus", "CollectTriage" ]
    }
  ]
}
```

The action only queues the scan and returns, so its place in the list does not hold up `Suspend`,
`Kill` or anything else. It only reads, so it also runs for a process BruceEDR refuses to contain.
A process that the second opinion already scanned is not scanned twice. Like every playbook action
it runs in enforce mode only.

## From the command line: `--scan`

```powershell
& "C:\Program Files\BruceEDR\BruceEDR.exe" --scan "C:\Downloads\setup.exe"
```

It asks every scanner that is switched on, prints one line per scanner, and exits with:

| Exit code | Meaning |
| --- | --- |
| 0 | At least one scanner looked at the file and none detected anything. |
| 3 | A scanner detected the file. |
| 2 | No scanner could answer, or a scanner failed. This is not a clean answer. |

It starts no engine and no monitor, needs no running service, and changes nothing: a detected file
is left exactly where it was. Run it from an elevated prompt when you use Defender's command line
tool or your own scanners; AMSI answers without elevation.

## Limits you should know

- **A scan sees the file, not the memory.** Code that was injected into a process, unpacked at run
  time or never written to disk is not in the program file. A clean scan of `powershell.exe` says
  nothing about the script it is running. BruceEDR's behaviour rules and memory scan cover that side.
- **AMSI providers differ.** AMSI was designed for scripts and macros. Some products inspect a
  program file handed to them through AMSI as thoroughly as they would on disk, and some look only
  for script content. A clean AMSI answer for an executable is weaker than a clean answer from the
  product's own file scanner. That is why Defender's command line tool and your own scanners are
  asked as well.
- **Defender's AMSI provider only answers while its real-time protection is on.** With real-time
  protection paused, AMSI is reported as `not scanned` with the reason (error 0x80070015, "not ready"),
  and Defender's command line tool still answers. In the live test of 3.7.0 this meant an AMSI
  `DETECTED` on a program file was never seen: with protection on Defender removed the test file before
  it could be read, and with protection paused AMSI did not answer. The AMSI detection path is covered
  by tests with a stand-in provider only.
- **The real-time scanner was there first.** If the antivirus already knew the file, it would
  normally have blocked it before the process started. The second opinion mostly catches what real-time
  protection did not act on: a file that was excluded, a product in passive mode, definitions that
  arrived after the file did.
- **Heuristic names are weaker than family names.** A name that ends in `!ml` or says `Suspicious`
  is a guess by the product. Treat the points as a reason to look, and check the hash.
- **The file can change between the hash and the scan.** The hash is taken first and each scanner
  then reads the file itself, so a file that is rewritten in that moment is filed under the earlier
  hash. The file is never locked against the program that owns it.
- **One answer per file content per hour.** A clean answer is reused for an hour. Restart the agent
  to forget every answer.
- **Output language.** Defender's threat name is read from the English `Threat :` line of
  `MpCmdRun.exe`. If a localized Windows prints that line differently, a Defender detection is
  reported as an error (exit code 2 with no threat named), never as clean.
- **A detection may be seen twice.** When the AMSI provider is Microsoft Defender, a detection of
  a buffer BruceEDR handed over may also appear in Defender's own event log, named after
  BruceEDR's process.

## Privacy

BruceEDR sends nothing anywhere for a scan. The file is read on this machine and handed to software
that is already installed on this machine: the registered AMSI provider, `MpCmdRun.exe`, or the
scanner you named. No hash and no file is uploaded by BruceEDR, and no online scanning service is
contacted.

What the antivirus product does with a file it is shown is that product's own behaviour, governed by
its own settings. Microsoft Defender, for example, may consult its cloud protection service or
submit a sample if you have those features switched on. Change that in the product, not in BruceEDR.

The scan event that goes to your sinks carries the file's path, its SHA-256 and each scanner's answer.
If your webhook or syslog server is off this machine, those leave with every other event, as you
configured.

## What BruceEDR never does here

- It never changes, moves, deletes or quarantines the scanned file because of a scan. Containment is
  the playbook's job and follows the score.
- It never adds an antivirus exclusion, never switches off real-time protection and never changes a
  setting of any security product.
- It never downloads a scanner, and never runs a scanner program that a standard user could have
  replaced.
- It never lowers a score because a scan was clean.

## Checking that it works

1. `BruceEDR.exe --scan C:\Windows\System32\notepad.exe` should print `clean` for each scanner that
   can answer, a reason for each one that cannot, and exit with 0 when at least one answered.
2. To see a detection, use the antivirus industry's harmless test file (the EICAR test file) in a
   **test machine**, never on a machine you need to stay quiet: every antivirus alarms on it, by
   design. With real-time protection on, the antivirus removes the test file the moment it is saved,
   which is the antivirus doing its job, and then there is nothing left for `--scan` to read. Whether
   to pause real-time protection in your test machine for this check is your decision and is done in
   the product itself; BruceEDR never changes it. With the file on disk, `BruceEDR.exe --scan` on it
   should print `DETECTED` on the Microsoft Defender line (the AMSI line reads `not scanned` while
   real-time protection is paused, see the limits above), exit with 3, and leave the file where it was.
3. For the second opinion itself, raise a verdict ([FIRST_HOUR.md](FIRST_HOUR.md) shows safe ways) and look for
   the `Antivirus scan` event that follows it in the event feed, under the same incident id.
