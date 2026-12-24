# BruceEDR beside your antivirus

BruceEDR is not an antivirus. It watches what programs do (who started what, which files and
credential stores they touch, where they connect) and scores that behaviour. It does not scan files
for known malware and it does not replace Microsoft Defender or any other product. Run it beside
one. This page says how the two sit together, what BruceEDR never does to another security product,
and the few settings you may want on each side.

Short version:

- Leave your antivirus on. BruceEDR does not register with Windows Security Center, so Windows does
  not switch Microsoft Defender off or into passive mode because BruceEDR is installed.
- BruceEDR finds the antivirus you have and shows it. It only reads.
- BruceEDR never suspends, kills, firewall-blocks or quarantines another security product, even in
  enforce mode.
- When Microsoft Defender detects something, BruceEDR reads that detection from Defender's event
  log, sends it to your SIEM with everything else, and adds it to the score of the process involved.
  The AvBridge companion does the reading; the installer selects it.

## What BruceEDR never does to another product

- It never adds an exclusion to Microsoft Defender or to any other antivirus. This page prints the
  exclusions you may want; you run the commands yourself, as an administrator, if you decide to.
- It never turns real-time protection, tamper protection or any other setting off, and never
  changes a Defender or third-party setting, policy, service or driver.
- It never stops, suspends, blocks or quarantines another product's processes or files (see
  "Containment leaves security products alone" below).
- It never touches another product's quarantine, its logs or its definitions. It reads one event
  log, `Microsoft-Windows-Windows Defender/Operational`, and asks Windows three read-only questions
  (two WMI queries and the state of the Defender service).

If you find BruceEDR doing any of these, that is a bug. Please report it.

## Seeing what is installed

```
BruceEDR.exe --security-products
```

Needs no administrator, starts no monitoring and changes nothing. It lists each antivirus product
Windows knows about with its state, whether its definitions are current, and (for Defender)
whether real-time protection is on. The same list is in the start-up log of the agent, in the
control API's `/status` answer (`securityProducts`), and in the status the desktop app reads. While the
agent runs it looks again every five minutes and logs a line only when something changed, for
example `security products: changed: Microsoft Defender Antivirus: off`.

The exit code is 0 when at least one product says it is protecting the PC and 1 when none does, so
a script can check a fleet with it.

Where the answers come from:

| Source | What it gives | Where it exists |
| --- | --- | --- |
| Windows Security Center (WMI `root\SecurityCenter2`, class `AntiVirusProduct`) | every registered antivirus, Microsoft's or not: name, on or off, definitions current | Windows 10 and 11. Not on Windows Server. |
| Defender's own WMI class (`root\Microsoft\Windows\Defender`, class `MSFT_MpComputerStatus`) | Defender only: enabled, real-time protection, definition age, running mode, version | wherever Defender is installed, Windows Server included |
| The Defender service (`WinDefend`) | running or not | last resort when neither of the above answers |

On Windows Server there is no Security Center, so BruceEDR can only see Microsoft Defender there. A
third-party antivirus on a server is not listed, and the output says so. Its processes are still
left alone by containment, because that works from the vendor list below and not from this list.

Words used for the state: `on`, `off`, `snoozed` (its user switched it off for a while), `expired`
(its licence ran out), `passive` (Defender beside another antivirus on a machine onboarded to
Defender for Endpoint: it scans and reports but does not block), `unknown`. "not reported" for a
detail means Windows did not say, which is not the same as off.

Settings (`bruce.config.json`):

```json
"integrations": {
  "securityProducts": { "detect": true, "protectFromContainment": true, "vendorsPath": "integrations/security-vendors.json" },
  "defenderEvents":   { "enabled": true, "score": 40 }
}
```

## Containment leaves security products alone

In enforce mode BruceEDR can suspend a process, block it at the firewall, quarantine its file and
end it. Two security agents doing that to each other leave a PC with neither. So three checks sit
in front of every one of those actions (`Response/ContainmentGuard.cs`):

1. **Protected processes.** Windows runs antivirus engines as protected processes (Defender's
   `MsMpEng.exe`, and the main service of most third-party products). BruceEDR refuses any
   protected process outright. This needs no list.
2. **The security vendor list** (`integrations/security-vendors.json`). Antivirus products also run
   parts that are not protected: the tray icon, the scanner you start by hand, an updater. A
   process is left alone when all of these hold:
   - its program file carries a **valid** Authenticode signature (the file was not changed after
     signing and the certificate chain verifies);
   - the publisher that signature names is on the list, by its exact name;
   - the file sits where only administrators can write (not a copy in a user's folder or in Temp);
   - it is not a script host (`powershell.exe`, `cmd.exe`, `python.exe` and the like), whoever
     signed it.
3. **The safe-process lists** (`safe-processes/`), for anything else a machine needs. See
   `safe-processes/README.md`.

Detection is not changed by any of this. The process is still scored, the verdict is still
recorded and sent to every sink, and the log says why nothing was done:

```
pid 5120: playbook 'high-score-untrusted' refused because egui (C:\Program Files\ESET\ESET Security\egui.exe) is signed by ESET, spol. s r.o., on the security vendor list (ESET); BruceEDR does not act against another security product; nothing was suspended, blocked or killed (verdict recorded)
```

In monitor mode the same line reads "enforce would refuse".

### The trade-off, plainly

A program signed by a listed vendor is **reported, not contained**. Attackers know this pattern:
they take a real, signed antivirus program and make it load their own DLL (side-loading). BruceEDR
narrows that in two ways. A copy of the vendor's program anywhere a standard user can write is
treated like any other program and contained, and that is where side-loading is usually staged.
And the verdict is still raised, so you see it and can act by hand. What is left: if an attacker
with administrator rights plants a DLL inside the vendor's own install folder, BruceEDR will score
and report that process and will not suspend it. By then the attacker has administrator rights on
the machine. If that trade is wrong for you, set `protectFromContainment` to `false`; protected
processes and the safe-process lists still apply.

Microsoft is a special case. Microsoft signs Windows itself, PowerShell included, so a Microsoft
publisher on the list only counts inside the folders named with it (Defender's own). An entry for a
Microsoft publisher without folders is ignored and the log says so.

### Adding a vendor

Do not edit `security-vendors.json`: an upgrade replaces it. Create
`integrations/security-vendors.local.json` beside it. Every file named `security-vendors.*.json`
in that folder is read, and upgrades leave yours alone.

1. Find the publisher name. In PowerShell, on one of the product's programs:

   ```powershell
   (Get-AuthenticodeSignature "C:\Program Files\Vendor\Agent\agent.exe").SignerCertificate.Subject
   ```

   The publisher is the part after `CN=`, up to the next comma that is outside quotes. For
   `CN="ESET, spol. s r.o.", O=...` it is `ESET, spol. s r.o.`. The status must be `Valid`.

2. Write the file:

   ```json
   {
     "description": "Security products on our machines that the shipped list does not name.",
     "vendors": [
       { "publisher": "Example Security Ltd", "product": "Example Endpoint", "note": "our backup EDR" },
       {
         "publisher": "Big Vendor Corporation",
         "product": "Big Vendor Antivirus",
         "folders": [ "%ProgramFiles%\\Big Vendor\\Antivirus" ],
         "note": "this vendor signs many other programs, so only its antivirus folder counts"
       }
     ]
   }
   ```

   - `publisher` is matched exactly, without regard to case. No wildcards.
   - `folders` is optional. With it, the entry only counts for programs under those folders. Use it
     for a vendor that signs much more than a security product. Environment variables expand.
   - `product` and `note` are for people.

3. Make sure only administrators can change the file. A list file that a standard user could edit
   is **not loaded**, and the start-up log names it with the reason. Under `C:\Program Files\BruceEDR`
   that is already so.

4. Restart the agent (the list is read at start-up) and check the log line
   `security vendors: N publisher(s) whose signed, installed programs containment leaves alone`, or
   run `BruceEDR.exe --security-products`, which prints the count and any file it refused.

## Microsoft Defender's detections in BruceEDR

Defender writes each detection, and what it did about it, to its Operational event log. While
BruceEDR monitors, the AvBridge companion reads these events as they are written:

| Event id | Meaning | In BruceEDR |
| --- | --- | --- |
| 1006, 1116 | malware or unwanted software detected | a WARN detection event; scored |
| 1015 | suspicious behaviour detected | a WARN detection event; scored |
| 1007, 1117 | Defender acted (quarantine, remove, clean, block, allow) | an INFO detection event |
| 1008, 1118, 1119 | Defender tried to act and failed | a WARN detection event: the threat may still be there |

Each one goes to every sink (the event log file, syslog, the webhook, the audit log, the desktop
app's feed) with `category` `detection`, `trigger` `Microsoft Defender detection` and rule id
`integration-defender-detection`, so your SIEM gets Defender's verdicts and BruceEDR's behaviour in
one stream with one host name and one clock. The event's reasons carry the threat name, severity,
category, path, the program involved, the action, and Defender's own detection id and event id.

**Scoring.** A detection adds `integrations.defenderEvents.score` points (40 by default) to a
process BruceEDR is following when:

- Defender names the process by its process id, and that id still belongs to the same process; or
- the file Defender detected is the program that process is running; or
- Defender says that program was handling the file, and exactly one running process runs that
  program. A browser runs twenty processes from one program and the event does not say which one
  it was, so in that case nobody is charged and the event alone carries the information.

Each detection scores a process once, however many events Defender writes for it. A program that only
opened or downloaded the detected files is scored once in all, however many files there were, so a file
server or an archive program is not contained for what it was handed. A detection that
matches no followed process scores nothing; it is still reported. Set `score` to `0` to report
without scoring, or `enabled` to `false` to leave the log unread.

On a PC without that log (Defender removed, or replaced by another antivirus that uninstalls it)
the start-up log says `Microsoft Defender detections: not available` once, as information. It is
not an error and nothing else is affected. Detections made by a third-party antivirus are not read
in this version; forward that product's own log to your SIEM.

Limits worth knowing: Defender writes the event a moment after it acts, so the process may have
exited already; BruceEDR reads events written while it is running, not older ones; and the event is
Defender's opinion, passed on as it is.

## Exclusions you may want, on each side

You may not need any. Try without first. Every exclusion is a place where one product stops
looking, so add the smallest one that fixes a real problem.

### In your antivirus, for BruceEDR

| Folder (default install) | What is in it | Why an antivirus might react |
| --- | --- | --- |
| `C:\Program Files\BruceEDR\quarantine` | the quarantine vault | Files are stored encrypted, so there is normally nothing for a scanner to match. An exclusion only matters if your antivirus locks files in it while BruceEDR writes. |
| `C:\Program Files\BruceEDR\triage` | triage packages (zip files of evidence about an incident) | A package holds no copy of the program and no memory: its hash, modules, command line and connections, as text. An antivirus that matches on those command lines and deletes a package destroys your evidence. |
| `C:\ProgramData\BruceEDR` | saved sessions, the heartbeat, Scout's state | Frequent small writes; no executables. |

The paths follow `response.quarantineVaultPath`, `response.triageOutputPath` and the install folder
if you changed them.

For Microsoft Defender, an administrator can add them like this. BruceEDR does not run these for
you and never will:

```powershell
# Run in an elevated PowerShell. Adjust the paths if you installed elsewhere.
Add-MpPreference -ExclusionPath "C:\Program Files\BruceEDR\quarantine"
Add-MpPreference -ExclusionPath "C:\Program Files\BruceEDR\triage"
Add-MpPreference -ExclusionPath "C:\ProgramData\BruceEDR"

# Only if Defender slows the agent down: stop scanning files the agent itself opens.
Add-MpPreference -ExclusionProcess "C:\Program Files\BruceEDR\BruceEDR.exe"

# See what is excluded, and take one back.
Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess
Remove-MpPreference -ExclusionPath "C:\ProgramData\BruceEDR"
```

On a managed PC these settings may be set by your organisation (Intune, Group Policy) and the
commands will be refused or overridden; ask whoever manages Defender. For another antivirus, add
the same three folders in its own exclusions screen.

Do not exclude the BruceEDR install folder as a whole, and do not exclude `rules` or `intel`:
nothing there needs it.

### In BruceEDR, for your antivirus

Nothing to do for the products on the shipped vendor list, and nothing for any antivirus engine
that runs as a protected process. For a product that is not on the list, add its publisher as
described under "Adding a vendor". If one of its helpers is unsigned, add that program's full path
to a file in `safe-processes/` instead. Such an entry counts only for a program Windows runs under a
service account (SYSTEM, LOCAL SERVICE or NETWORK SERVICE). A tray icon or a scanner you start runs
as you, so an entry does not protect it: if it is signed, add its publisher to the vendor list,
otherwise stay in monitor mode.

If BruceEDR keeps scoring your antivirus for doing its job (opening other processes, reading
browser files to scan them), that is noise, not harm: nothing is done to it. You can quiet a
specific program with a watchlist `allow` entry.

## Passive mode and running two products

- **BruceEDR does not make Defender passive.** Windows switches Defender off (or to passive mode on
  machines onboarded to Defender for Endpoint) only when another product registers itself with
  Windows Security Center as an antivirus. BruceEDR does not register, because it is not one.
- **Defender in passive mode still writes detections** from the scans it runs, and BruceEDR reads
  them the same way. `--security-products` shows the state as `passive`.
- **A third-party antivirus as the active product** is the normal case BruceEDR is built for:
  Security Center lists it, the vendor list keeps containment off it, and Defender's log may be
  absent, which is reported quietly.
- **Two agents, one event.** Your antivirus may block a file a moment before BruceEDR scores the
  process that dropped it. Both are right. In enforce mode BruceEDR may then try to contain a
  process the antivirus already ended; the log says the process no longer exists.
- **Enforce mode beside another EDR.** Start in monitor mode, as with any install, and read what
  enforce mode "would" do for a few days. Two products that both isolate the network or kill
  processes need one owner for those decisions; let BruceEDR report and the other product act, or
  the reverse.

## What was tested

Be clear about this before you rely on it.

| Product | Found by `--security-products` | Containment leaves it alone | Its detections read |
| --- | --- | --- | --- |
| Microsoft Defender Antivirus (Windows 11) | tested on a live machine | the list loading, and its refusal when a standard user can change it, tested on a live machine; a refused containment of a Defender program was checked with tests that stand in for the signature, not live | tested on a live machine |
| Microsoft Defender on Windows Server | built for it (falls back to Defender's WMI class), not tested live | by protected process and the vendor list, not tested live | same event log, not tested live |
| ESET | publisher name checked against real ESET program files; not otherwise tested | by the vendor list, checked with tests that stand in for the signature, not on a live ESET machine | not read |
| Every other vendor on the list | not tested | by the vendor list; the publisher names are the ones these vendors are known to sign with and were not each checked against a live install | not read |

If a publisher name on the shipped list is wrong for your version of a product, that entry protects
nothing (it never causes harm), and the fix is a line in `security-vendors.local.json`. Tell the
project so the shipped list can be corrected.

The reading of Windows Security Center's `productState` number (on, off, snoozed, expired,
definitions current) follows the convention inventory tools use; Microsoft does not document that
field. Defender's own WMI class and its event ids are documented by Microsoft and were checked
against that documentation.

## Troubleshooting

| You see | It means | Do |
| --- | --- | --- |
| `security vendors: security-vendors.json not loaded: ... can be changed by ...` | a standard user can edit the list file or a folder above it, so it is not trusted | install under Program Files, or remove the write permission for users on the file and its folders |
| `security vendors: ... publisher '...' signs Windows itself ...` | a Microsoft publisher was listed without `folders` | add the folders its security product lives in |
| `security products: no antivirus product was found` | Windows lists none, and Defender does not answer | turn an antivirus on in Windows Security; BruceEDR is not a substitute |
| `Microsoft Defender detections: not available, ...` | there is no Defender event log to read on this PC | nothing; it is information |
| `Microsoft Defender event log stopped and was not reopened ...` | the subscription to the log ended (the event log service was restarted, or the log was disabled) | restart BruceEDR; check that the log is enabled in Event Viewer |
| your antivirus flags `BruceEDR.exe` or a triage package | a behaviour monitor looks like what it monitors | the programs are not code-signed, so make sure the file came from this project's release page, then add the exclusion above |
