# Changelog

All notable changes to BruceEDR. This project follows [Semantic Versioning](https://semver.org/).

## [3.11.5] - 2026-12-25

The last small points left after 3.11.4 (#143).

### App and config

- **Saving from the app keeps your config file as you wrote it.** Only the settings that changed are written. Comments, your own keys, the order, the layout and the line endings stay. When a file can only be written whole, the message says that comments and unknown settings are gone.
- A setting name with a typo no longer blocks saving. It stays in the file, and the message says that it has no effect. A page that was open while the name was mistyped does not write over your correction.
- **Today's VirusTotal requests are shown** on the Integrations page and in `--doctor`. The daily limit is counted once for the PC, lookups from the app and the command line included, and survives a restart.

### Detection

- **An unsigned Chromium browser reading its own profile is warned about and not contained.** Chromium, ungoogled-chromium and portable builds reached the contain score for opening their own passwords and cookies. Reading another program's store, an archive in Temp, an autostart entry, Telegram's bot service or an `.onion` name makes the whole profile count.
- **A large program is no longer flagged in its own files while its signature is still being read.** On a slow start Discord could reach the contain score at sign-in. Its own stores now wait for the signature, 20 seconds at most, and count in full when no valid one comes. The wait ends early when the program packs an archive or is suspicious for another reason, and everything else is scored at once.
- **"This program, this folder".** Stop one rule offers `credential-stores`: one program is quiet for the stores below one folder, and the same rules keep counting everywhere else.
- Malware called `winword.exe`, `chrome.exe` or `msiexec.exe` is no longer excused by the two staging rules when it runs from outside its usual folder without a valid signature.
- Whole buffers of events that Windows drops because BruceEDR read too slowly are counted, shown in the status bar and named in the log.
- A group of programs can no longer fill the short-name lookup to hide a file. More wallets, Telegram, Opera and Windows' hashed short names are recognised.
- `%win%` in a rule works with `regex` only. A rule that uses it with another operator gets a note that names it.
- **A browser opened for remote control, or with an extension from a folder, on your real profile now scores.** Started by an unsigned program in a user's folder it warns. Selenium, Playwright and similar tools stay quiet with a profile of their own, and so does a headless browser that makes a temporary one.

### Installer and service

- **Cancelling an installation gives back a service that ran from another folder**, with its own path, config and state. It was taken over and then removed.
- **After a cancelled uninstall every service is as it was**: on its own config, and stopped if you had stopped it. If the uninstall had closed the app that was monitoring, the service starts in its place.
- A core service that cannot start tells Windows so, and Windows tries again after 5 s, 30 s, then every 5 minutes, beside the watchdog.
- An upgrade keeps a companion on the config it was installed with, from this version on.
- An installation that is undone no longer leaves a copy of the program behind until the next restart.

### Kernel driver (optional, lab only)

- A refused program could leave an empty file in a guarded store when the driver could not name the file. Such an open is refused first.

### API Studio and Scout

- Exported `.http` files contain multipart bodies. A request that would read a local file, or whose body a client would change, is written as comments and says why.
- **Redacted exports hide every variable that holds a credential**, whatever it is called, and keep the names of cookies.
- File fields of Swagger and OpenAPI forms import as files, an OpenAPI file with servers on its operations no longer warns that it has none, and bash commands that join two quoted parts import correctly.
- Scout's boot loop breaker counts a power-off after a re-arm in the same start.

## [3.11.4] - 2026-12-24

The follow-ups of the 3.11.3 audit: about 130 smaller findings, issues #136 to #141. The ones to know about: a failed or cancelled upgrade puts the old version back, links in the app no longer open with administrator rights, and the kernel driver lets other programs start a protected browser again.

### Security

- **Links and folders open with your rights, not the app's.** The app runs as administrator and opened them through the user's own registry settings, so a program without rights could choose what started as administrator. When they cannot be opened safely, the address is offered for copying and nothing starts.
- **A typing mistake can no longer switch enforcement off.** When a setting in `bruce.config.json` was mistyped, any save in the app wrote the default over it. The save is refused now and names the setting.
- A website on your API Studio allowlist could redirect the console to a service on this PC or on the internal network. Read-only mode refuses every verb that is not known to only read, `PURGE` and `MOVE` included.
- Malware named `telegram.exe`, `ntdsutil.exe`, `mmc.exe` or like another Windows program is no longer excused for its name when it runs outside the Windows folder, and an unsigned `Brave-Browser.exe` cannot read that browser's passwords unscored. Rules find the Windows folder with `%win%`; a `Windows` folder made on a data drive does not count.
- A program that swaps its file while its signature is read is not judged by the other file.
- The profiles routes of the control API no longer return passwords and tokens from command lines and reasons, and the user name and password in a webhook address stay out of logs, status files and events.
- Nothing in a log can close or imitate the evidence block of an Explain request.

### Detection

- **Large programs.** Allow, Stop one rule, contain on sight and indicator feeds by SHA-256 silently did nothing for a program file over 64 MB. They work up to 1 GB, and count a moment after that version first starts.
- **Short names.** A file opened by its 8.3 name (`USERDA~1`) is scored like the same file under its long name. A program that tries to bury one among many made-up names is named in the log and scored for it.
- **More spellings.** `wmic path win32_shadowcopy delete`, `mshta` and `regsvr32` with a script on a network share, WebDAV on another port, a moved Startup folder, Docker logins, the Atera agent, 32-bit COM hijacks, `InprocHandler32`, Discord's versioned webhook address, and `regedit /e` of SAM, SECURITY and SYSTEM.
- **Fewer false alerts.** Links with PowerShell or administration words opened in a browser, `cmd /c certutil`, Event Viewer from a 32-bit program, C++ Debug builds, Windows' own default computer names, domain names in other alphabets, and OneDrive updating itself.
- A program that opens several connections at each check-in is recognised as a beacon.
- The memory scan covered about 70 MB in its time. It searches several hundred MB a second, looks at injected code first, and the log says when a process was read only in part.
- Events that Windows throws away under a flood are counted, shown and warned about. The app says so when the registry monitor runs on its weaker fallback.
- A program that opens very many registry keys can no longer make BruceEDR forget who had the Run key open. After the clock was put back, repeated events are reported at once and not hours later.
- A program that took over the process id of an ended one no longer inherits its name, trust or connections.
- Watchlist paths may use forward slashes and machine-wide variables such as `%ProgramFiles%`. An entry that can never match is refused with the reason. **Exceptions, watchlist and safe-process entries with `%LOCALAPPDATA%`, `%TEMP%` and other per-user variables are no longer used.** The service never matched them, but the app did when it was the engine: write the full path. Indicator feeds take names in any alphabet.
- A rule whose pattern runs out of time is named in the log. A rule with two `none` lists is refused, because the first was silently lost.
- Releasing a program no longer holds up detection while the firewall is asked.

### Service, logs and companions

- **The audit check has a third answer.** It said TAMPERED when it could not read the log or after `telemetry.auditPath` was changed. It says "could not be checked" now, and `/api/v1/audit/verify` has a field `state`. A lost anchor can be accepted with `BruceEDR.exe --audit-ack` beside the running service.
- A crash in the middle of an audit record no longer makes the log read as tampered for good, and an audit log over 1 GB can be opened again. After a failed `--install`, the Application log says whether the service or only its watchdog task failed.
- `/api/v1/profiles/{pid}` answers for every followed process, and for a reused id with the program that runs now.
- **Companions.** A second copy of a companion no longer pushes the running one off the core or sends every event twice. After a wrong PC clock or a reinstall they get every event from the core's start, without a false warning about missed ones. Windows starts a companion again that could not start.
- **Forwarder.** Saving an unrelated setting no longer closes its connections or writes a false "unconfirmed at shutdown" warning. A login in the webhook address is used to sign in. Syslog without a server name sends nothing and says so; it used to send to this PC and count the events as sent. The core no longer says at every boot that an installed Forwarder is missing.
- **Scout.** Lowering a rule to a dry run also stops matches that were still waiting. A changed PC clock no longer stretches the cooldown and the hourly cap, or hides a power-off loop. A second match during a lockdown says what already holds. A mistyped rule mode is a dry run, as documented.
- The antivirus bridge sends a detection again when the core was too busy to score it.

### Installer

- **A failed or cancelled upgrade puts the old version back**, with its files, services, watchdog and settings. It used to leave the PC without BruceEDR. The same goes for a cancelled first install, repair or uninstall. The last page no longer says "Your system has not been modified".
- A missing or damaged companion program no longer blocks repair, uninstall and upgrade. An upgrade from 3.11.3 or older still runs that version's own steps; if it fails for this reason, copy the `companions` folder back from the zip of the installed version first.
- Installing the MSI over an unzipped copy stops its service first, so no restart is needed. A service with a name of its own comes back after an upgrade, from this version on.
- Uninstalling closes the desktop app first, so programs it had blocked or frozen are released.

### Kernel driver (optional, lab only)

- With kernel blocking on, no other program could start a protected browser. The driver now leaves alone the two handles Windows needs for a start.
- A refused program could still empty a guarded file by opening it by its file id. Any folder called Google, Microsoft or Discord could not be renamed. Both are fixed.
- A driver loaded after the service started is found within five minutes, and `--doctor` says only what it can see.
- The driver passes every row of the lab again, also under Driver Verifier.

### App

- The activity chart, the maps and Insights count correctly after a clock change, on long runs and with many processes. Browser cache churn no longer pushes deleted and renamed files out of the File map.
- Practice replays no longer push live detections out of the incident library, which keeps 100.
- A cut-off answer from a provider is shown as cut off and not saved. A Refresh that fails leaves the saved explanation on screen. The built-in explainer covers ransomware and says only what the rule saw.
- With the service monitoring, a process that ended or was released says so, and the row of a frozen one is never pushed off the list.
- "Monitor even when this app is closed" checks first and stops monitoring only when the install can go ahead.
- Integrations says "Not sent" while the Forwarder is stopped.
- **Keyboard and screen readers.** Buttons, chosen filters, results and status messages are named and announced, the session menu works from the keyboard, and Enter in the page finder opens the page you chose.

### API Studio

- Commands copied from Chrome and Edge (cmd and bash), short option groups such as `curl -sX POST`, HAR forms, Postman path variables and OpenAPI files with a relative server import as the request they describe. What cannot be imported is named in a warning, and a file that an import names is never read.
- A path parameter called `token` no longer receives your live token, and a recording that holds only a session cookie is marked as sensitive.
- Exports encode values, name the right key header, and are written as comments when running them would read a local file or send a second request.
- Version numbers and image names are no longer reported as e-mail addresses, nor host names such as `aurora-0` as database errors.
- `api analyze` after a failed send gives no grade. Short passwords and secrets in addresses are masked on screen. `api import` keeps the variables you set and loads Postman environments.

## [3.11.3] - 2026-12-24

A full audit of 3.11.2 with about 270 fixes. The ones to know about: ways in which a program could keep itself from being contained or reported, ways in which a standard user could silence or stop BruceEDR, ordinary software that enforce mode could have contained, and an app that looked dead while the service did the monitoring. **Update if you run 3.11.2 or older.**

### Security

- **A program could decide whether it is reported.** A crafted text on its own command line made the verdict fail before it was written or acted on. Every verdict is now written and answered, whatever the text.
- **A program could pass as somebody else's.** By overwriting its own name in memory, by swapping files under its path, by renaming its running file, or by running from a folder whose name ends in a dot or a space (`C:\Program Files.`), it was taken for a trusted program, or could no longer be suspended or ended ("pid reused"). BruceEDR now judges the file Windows itself says the process runs.
- **A standard user could silence BruceEDR.** By holding the log files open, by holding a rule pack or safe list open during a reload, by taking the name of the one-engine lock or of Scout's lock first, by posing as the core to the companions, or, with the control API on, by flooding it. The locks moved to a place only administrators can enter, the files that cannot be read are read again until it works, and both ends of the companion pipe check who is at the other end.
- **The incident log and the audit log are readable for SYSTEM and administrators only.** Every account on the PC could read them, command lines of other users included. A SIEM agent that reads the file has to run as SYSTEM or an administrator.
- **A locked file cannot stall the engine.** One program holding its own file could stop detection, containment or the antivirus second opinion for every other program. Files are read with a time limit now, and one that cannot be read counts as not verified. Programs on network shares are no longer opened by the service.
- Any user could get an installed program such as a browser cut off the network for everyone. Only the one process is frozen now; a block by path is for programs a user can write, watchlist convictions and your own actions.
- What hides a row in the app (Mark reviewed) is kept where only administrators can write. .NET startup hooks from a user's environment are ignored by every BruceEDR program.
- With `api.control.address` set to `localhost` the control API listened on every network address. It listens on this PC only.
- YamlDotNet 18.1.2: a tiny Sigma file could end the agent at every start (GHSA-r5w3-c3gf-w53h). Deeply nested Sigma conditions, recordings and API descriptions are refused too.
- Passwords and tokens quoted in a detection's reasons, and passwords on ordinary commands (`net use`, `cmdkey`, `psexec`, `curl -u`), are removed before an event is written or sent.

### Detection

- **Script text is really read.** On a live PC the AMSI monitor took a script's file name for its text. Script rules now see what runs, typed and encoded commands included, up to 16,384 characters.
- **Fewer false alerts.** The Epic Games Launcher, Outlook, the AWS CLI, `kubectl`, a mail program opening attachments, `curl` from your own network, `ssh` to a home server, Windows exploit protection, WinSCP, `-ea SilentlyContinue`, photo `.xmp` files, xz and zstd archives, Chrome's own wallet extension, crash handlers of Discord and other Chromium apps, and a portable TightVNC viewer are no longer reported, or no longer enough to contain a program. A second name or address of the same weak kind no longer adds up to a containment.
- **Programs that were frozen for somebody else's work.** Archives another program unpacked were charged to a bystander, and moved to the vault; an archive whose author is unknown adds to a warning at most now and stays where it is. A file server or archive program that opened two or three files an antivirus detected counts once, not once a file. A script handed to `--scan` is not charged to BruceEDR's own bridge.
- **Watchlist entries by path** hold from a program's first event, also for one that was running before BruceEDR started. An entry with points counted twice at every start; it counts once.
- **Fewer misses.** `irm ... | iex`, the second well-known AMSI bypass, quoted and shortened PowerShell switches, Defender exclusions set with `Set-MpPreference` or WMI, services and tasks pointed at another program, `rundll32` with a quoted path, `curl -sSLo` and its kin, AppCertDlls, `Policies\Explorer\Run`, master keys of Entra ID accounts, Phobos, Dharma and Makop file names, a hijacked thread, and a false `chrome.exe` that writes into the real one.
- After Windows corrected the clock by more than two seconds, or after days of drift, BruceEDR took every new program for a reused process id and refused to suspend it. Event times are kept in step with the clock.
- One program can no longer switch process-access monitoring off, a file hash added to a feed applies to programs already running, `url:` and MD5 indicators are used, and a program on a USB stick or disc image connected later is hashed and scanned.
- A contain-on-sight entry holds for malware that calls itself `svchost.exe`. An exception cannot be used by a file planted at the path of its parent program. An Allow by SHA-256 reads the file itself.
- The signal queue is four times as long, and the log says when events were lost.

### Response

- **Release releases.** Steps still waiting in the queue are called off, old blocks on the program are removed, and when another contained process still keeps it offline, the answer says which.
- Switching to monitor mode calls off what was still queued. Enforce mode starts only when the lists of the same save are in force.
- A frozen program that something else resumed is frozen again. Ending a program leaves the protected programs it had started running, and names them.
- A firewall block that was reported as missing on a busy PC is checked, and added another way when it really is.
- Isolation is refused where Group Policy ignores local firewall rules, a new allowlist replaces the old one, and the state survives a restart.
- A playbook limit in another spelling no longer makes its rule match every program.
- A read-only archive is really moved to the vault; it was called quarantined and stayed. After a power cut in the middle of a vault record, the next file taken can still be restored.

### Service and companions

- **The watchdog could restart a healthy service**, once after a wake from sleep, or over and over on a slow PC or after its settings changed. Windows also ended it after 72 hours and never ran it on battery. All of that is fixed, and a stuck engine is now noticed.
- A second save within half a second of the first was ignored, and a power cut during a save could leave the config empty.
- **Forwarder:** events wait while the SIEM is down and are sent when it is back (up to 4,096); connections the server closed are noticed; a typing mistake in the config no longer switches encryption off; and what the core finds at its start is sent too.
- **Scout:** an unlock always goes through, also with accented letters in the password, with a full disk, with a step still running or after a wrong clock; steps still due are called off by it; and the record of a lockdown says what was really done.
- `--purge` keeps the vault and the config it says it keeps. `--doctor` and `--selftest` report what the agent would refuse. An MSI upgrade keeps the config the service was installed with (from this version on), and waits when another program, such as the Services window, still has a BruceEDR service open.
- A VirusTotal lookup or submission from the command line no longer disconnects the running antivirus bridge, and its record arrives.
- The control API and the status say when detection does not answer, when a log or an output fails, and what monitor mode did not do. Events name the addresses and domains of a process.

### App

- **With the service monitoring, the app opens on the Dashboard** and no longer shows zeros and "not started". Its notifications, Explain, replays and the enforce question work with the service's detections.
- Marking one program on the set-up page no longer rewrites your own watchlist rules for others. A refused Start saves nothing.
- Allow, Stop one rule and Mark reviewed do what they say, or say why they cannot.
- Long drop-down lists scroll, a number box refuses what is not a number, and the maps, Insights and saved runs count correctly.
- Replays judge by the recording's own times, keep the parent a recorded event names and take one computer at a time. Exercises accept freezing the right process, and an edited certificate no longer passes the check.
- API Studio refuses requests hidden in imported files, drops keys on a redirect to another site, works behind a company proxy and keeps secrets out of its reports and exports.

### Known limits

- Upgrading from 3.11.2 or older puts a service installed with `--install --config <path>` back on the shipped config once more, because the old version does that part. Run the command again after the upgrade.
- A cancelled or failed upgrade can leave the PC without the service. Run the installer again.

## [3.11.2] - 2026-12-19

Fixes from an outside code review of 3.11.1. Each change was checked against the code before it went in: some proposed changes were left out because they would have undone an earlier fix, raised false positives or could not be tested here (listed at the end).

### Fixed

**Driver**

- **The driver waits for every caller before it unloads.** A handle check, a policy change or an agent switch still running while the driver stopped could touch freed memory. A process that is already exiting is no longer added to the guard's table.
- **Renaming or hard-linking a guarded file is refused,** as writing it is. A guarded file could be renamed, or linked under another name, and then changed through the unguarded name.

**Detection**

- Rule evasions closed: PowerShell switches written with `/`, a colon or a long dash; `certutil`, `bitsadmin` and `regsvr32` switches written with `-` or `/`; a Windows process name run from a network path or a subfolder of System32; the COM `TreatAs` key in the user hive; Defender exclusions added from a script or with `:` and `1` forms.
- Four command-and-control and collection rules (paste sites, webhooks, anonymous file drops, screen and clipboard capture) scored the same process again for each script or DNS signal; they now read the command line of the process start only.
- `curl -f` no longer matches the upload rule, and mail sent to a private or loopback address is not exfiltration.
- A valid signature no longer takes points off reading LSASS memory, touching the domain controller's `ntds.dit`, setting an Image File Execution Options debugger or hooking Winlogon.
- The ransomware check counts a program that deletes the user's files before it writes the encrypted copies.
- Points a signature does not excuse are no longer kept after the score decays below them.
- Credential stores of Brave, Opera, Vivaldi and Exodus are recognised as their own apps' stores.
- An IPv6 address that carries an IPv4 one matches the IPv4 range in a rule.
- The registry monitor keeps the names of up to 131,072 open keys in two generations; at 16,384 it used to forget them all at once and place no write until they were opened again.

**Security**

- The signature check verifies the file through one open handle and reads the signer from the result it verified, and also looks in SHA-256 catalogs. On a sweep of 4,900 Windows and program files no verdict or publisher changed.
- A folder with no access list at all (a NULL DACL) is treated as writable by anyone. Windows DLLs used for signatures, AMSI and the driver are loaded from System32 only.
- A process id that was reused by a program of the same name in another folder is no longer judged by the old program's file.

**Response**

- Every action on a process (read its file, end it) is pinned to the process it was decided for, so a reused process id is never acted on. Isolation and release no longer overlap. One firewall rule that cannot be removed no longer stops the others.
- The quarantine vault refuses a folder a standard user owns and an item id that is not its own; its key is written to disk at once.
- `netsh`, `sc`, `schtasks` and `taskkill` run from System32 by full path.

**Companions and hosting**

- `--scout-unlock` clears a lockdown note left behind with no lockdown, which made the installer refuse to remove Scout.
- A rule-pack file reached through a link is refused, and a playbook or intel feed outside the install folder that a standard user can change is not loaded (the log says why).
- Syslog lines cannot be split by a newline in a field; TCP sends time out.

**App and assistant**

- A secret that appeared twice in an incident was removed from the AI summary only once; every occurrence is removed now.
- API Studio's curl export no longer turns a field starting with `@` or `<` into a file read, and masks secret query values.
- Triage wording for a process that was not contained no longer reads as if it had been.
- A replay no longer looks up real processes on this PC by the replay's process ids.

### Not taken from the review

- Changes to how rules that share a technique are counted, and to which process counts as a program's own helper: both could raise false positives and are filed.
- A second warning on `cmd.exe` for shadow-copy deletion, which would undo #111.
- Changes to the installer's upgrade and rollback during a Scout lockdown: they could not be built or tested here and one would have let a public property skip the lockdown check.
- Rewriting the permissions of the app's own folder under `%LOCALAPPDATA%`, a pipe caller check, and the triage zip and hash-size changes.

## [3.11.1] - 2026-12-18

Every open issue, fixed: eighteen of them, from the installer's dialogs to the registry telemetry the persistence rules read. One of the fixes (live registry writes, #132) switches on detections that could never fire on a running PC before, so the rules around it were reviewed for what Windows writes itself.

### Fixed

**Detection**

- **A valid signature no longer cancels the warning for explicit abuse (#114, #129).** With Microsoft on the trusted list a signed tool lost 30 points whatever it was doing, so a Microsoft program copied to a user folder and renamed `conhost.exe`, or `mshta.exe` fetching a remote payload, stayed under the warn line. Nine rules now keep their points under the discount: the PowerShell download cradle, certutil as a downloader, mshta and regsvr32 fetching remote content, wmic loading a remote style sheet, certutil under another name, a system process name in the wrong folder, an AMSI bypass and the UAC auto-elevation hijack. A rule opts in with `"undiscounted": true`. What management software trips in its ordinary work (an encoded PowerShell command, a scheduled task, a Run value, a build) stays discounted.
- **The LSASS rules decide who may open LSASS by the verified image, never by a name (#113).** A dumper copied to a user folder under the name `msmpeng.exe` or `werfault.exe` was skipped by both rules. They now ask whether the process verifiably is that Windows component.
- **An upgrade of BruceEDR with monitoring on no longer warns about LSASS (#96).** The Windows Installer's own service instance (`msiexec.exe /V`, started by the real service control manager under a service account, the genuine file) opens every process to see which files are in use. That one instance is no longer scored for opening LSASS. The msiexec a person starts, msiexec run as SYSTEM any other way and a copy of it are scored as before, and the Windows Installer stays a program that runs whatever it is given for everything else.
- **`cmd /c vssadmin delete shadows /all /quiet` is one warning, on the program that runs the command (#111).** The recovery rules matched both the launcher and its child. A copy of `cmd.exe` in another folder is still scored, and the ransomware chain still sees the deletion.
- **A console host (`conhost.exe`) no longer warns at 50 and 75 in console runs (#111, part 2).** The engine kept its first "not a Windows component" answer, made while it knew only the file name. It asks again when the full path arrives. Opens scored before the path arrived stay (25 each, below the warn line); a host whose opens all came before its path can still reach 75.
- **A script host's memory needs a stealer-specific string to score (#130).** PowerShell and cmd hold ordinary words in memory all the time; only a string specific to a stealer scores for them now, 20 points plus 5 for each such string.
- **The idle agent could settle at one full core (found in the lab pass).** The engine named the path of every file event of the agent's own with `Path.GetFullPath`. For a name with a tilde in it, and every Windows catalog file has some, that call asks the file system whether it is the short form of a longer name, which opens the file and each folder above it. Those opens are file events of the agent's own, which came back and were named the same way, so one touch of such a file kept the agent reading the disk for ever: about 30,000 signals a second, a full core, and most of the queue dropped. The agent's own file events are now dropped before their path is read, and the own-file check resolves the spelling of a path and nothing else.
- **A program you froze stays listed until you release it.** An analyst-suspended process was forgotten ten minutes after its last signal while still frozen, so Release disappeared.
- **A running engine does not load rule packs a standard user can change (#116),** when they are outside the install folder. It logs why, and `--doctor` reports a problem.
- **Live registry writes reach the rules (#132).** On a running PC Windows reports a value write with the key's handle and the value's name, and no key name: the monitor reduced it to the bare value name and dropped it, so a program that wrote a Run value was never scored live, and neither were the services, Winlogon, Image File Execution Options and Defender keys. The monitor now reads the Windows registry event provider, which names the key object of every open, create and write, and places a write by the open that made its handle. A program that opens a key itself and writes to it, which is every program started after monitoring began, is placed with the whole key. An unsigned program that writes a Run value scores 40 and a signed one 25, with the full key in the reason. `HKU\<account>_Classes` is shown as the key it is, so the COM hijack and `ms-settings` rules match live. (The kernel's own registry session could not do this: it names a key only when Windows announces the key being created, and Windows refuses a live session the list of keys already open. It is kept as the fallback if the provider's session cannot start.)
- **Windows writing its own settings is not scored by those rules.** A clean PC writes some of the keys the rules read: Group Policy applying Defender and account-control values, Windows servicing registering services, Defender keeping its state. A verified instance of those components (the genuine file at its own place, started the way Windows starts it) is not scored for the keys it writes in that work. Never by name: a copy elsewhere, PowerShell, `reg.exe`, an unsigned program and the Windows Installer are scored as before. The service-ImagePath rule no longer leaves out `msiexec.exe`, `trustedinstaller.exe` and `tiworker.exe` by name.

**Desktop app**

- **A Dashboard row leaves the list when its verdict no longer reaches warn and nothing holds the process (#131).** A signed program counted 50 minus the 30-point discount stayed listed as "Ended, score 20" until pruned, so one false positive could fill the list. A frozen, contained, suspended or terminated process stays. Incident triage makes a case only when the engine raised a verdict.
- **Every screen shows the score the engine decided on.** The Dashboard row, its arithmetic line, the Incident triage case and its steps, the process map, Live events and the service's rows read the discount the verdict actually took, so a signed `vssadmin` that warns at 50 no longer reads "score 20", and its process-map node is amber, not green.
- **The set-up replay of a scenario that comes with BruceEDR is judged by the lesson scores, warn 40 and contain 70 (#107),** so scenarios 03, 05, 07 and 08 end at the verdicts their lessons teach, and the banner says which scores are in force. A recording you load uses this PC's settings.
- **The sentences that say what BruceEDR is doing wrap instead of ending in an ellipsis (#110),** including the replay banner and the sidebar card.
- **A right-click on a Dashboard row selects that row before its menu opens.** The menu acted on the row selected earlier, and was greyed out right after you allowed a program.
- Checked and already fixed in 3.9.3, now pinned by tests (#105): the sidebar at 150% scaling, heading levels, Ctrl+K typing, the File map note and the cost of Stop.

**Installer**

- **Removing Scout during a lockdown explains itself at the dialog even from a window that is not elevated (#102).** Scout keeps a small note any account can read, `scout\public\scout-lockdown.flag`, while a lockdown is in force: no secret, only that it is and since when.
- **A repair you cancel half way no longer leaves 75 `TBD*.tmp` files and a pending restart (#108).** Each service a repair starts again has a rollback step that stops it before the old files come back.
- **An upgrade, a repair and an uninstall no longer leave an empty `HKLM\SOFTWARE\BruceEDR\Repair` key (#109).** One left by 3.9.3 to 3.11.0 goes with the first record a later upgrade or repair forgets, or with `BruceEDR.exe --purge`.
- **The Finish page's "Open BruceEDR" tick box no longer sits on a grey band, and the feature list no longer shows a "Companions" group with an installed icon while no companion is chosen (#105).**
- **#103 stays as 3.9.3 made it:** an upgrade keeps a stopped service stopped. An upgrade from 3.9.2 or earlier still starts it, because those versions keep no record; `docs/COMPANIONS.md` says so.

### Added

- Rule fields `parentPath`, `parentSigned` and `parentInstalled` (#117): where the program that started the matched one runs from and whether it is signed or installed. The rule README shows how to write a narrow exception on the parent.
- A warning or contain event for a trusted program's verdict carries an optional `TrustDiscount` field, the points the verdict took off `Score`. It is left out of every other event.
- The registry monitor logs a summary 30 seconds after it starts, then every ten minutes while value writes arrive: values seen and values it could not place.
- `--stop-for-rollback` on the three companion programs, the installer's own word for stopping a service before a cancelled repair puts the old files back.

### Changed

- **Scout, the Forwarder and the antivirus bridge are listed as features of their own,** without a "Companions" group. Their names, defaults and what an upgrade keeps are unchanged, so `ADDLOCAL=Core,Scout` and `REMOVE=Scout` work as before.
- `docs/DETECTION_LAB.md` now says what the engine counts once: a built-in check and the pack rule describing the same signal, not a pack rule and its Sigma twin (#115).
- Three more genuine Windows components are known by their verified file: `trustedinstaller.exe`, `tiworker.exe` and `mpcmdrun.exe`.

### Known limits

- Scoring the parent chain for a rule (the second half of #117) is not done: it would let any child raise the score of an installer, a service host or Explorer, which feeds containment. The new fields cover the narrow exception.
- Nothing yet shows a Windows Defender signature-update key reaching the rules live; `MpDefenderCoreService.exe` and `MpSigStub.exe` are not on the verified list.
- A cancelled fresh install or upgrade (not a repair) can still leave temporary files behind.
- A write through a registry key the program opened before monitoring began is not placed and not scored. The agent counts those writes and says so in its log. A program started after monitoring began is placed, and the lab's own trace of such a program showed the whole chain.

## [3.11.0] - 2026-12-18

Quiet out of the box. An audit ran 62 everyday activities (browsers, installers, package managers, sync clients, game launchers, backup agents, Windows services) through the real engine and the shipped rules under the neutral profile a new install starts on: 20 of them reached "Would contain" and 8 more warned. Now every ordinary one is quiet except Chocolatey's install line (a warning: it is a download-and-run line) and two kept by decision (see Known limits), while every attack case still warns or contains and every replay, education incident, rule challenge and self-test result is unchanged. A false positive can now be handled in two clicks without opening a hiding place.

### Added

- **Stop one rule for one program.** "Stop one rule for this program..." on a Dashboard row and in the "more" menu lists the rules the process really scored by; the chosen rule stops counting for that program only, and every other rule keeps watching it. Entries live in `bruce.config.json` (`detection.exceptions`), so an upgrade does not undo them, and adding one takes back what that rule had already given the running program. A program is named by its path where only administrators can write, by its path and publisher (or SHA-256) elsewhere, and a script host must also be narrowed to the program that starts it or a part of its command line. An entry that names too little is skipped and the log says why.
- **Allow where people look.** "Allow this program..." on the Dashboard row menu, as a labelled button under Suspend, Release and End, and on a Live events line; its tooltip says why when it is off. A signed program in a folder a standard user can write is allowed by its path and publisher (watchlist `path` entries gain an optional `signer`), so its updates stay allowed while a different or unsigned file at that path does not.
- **Mark reviewed (false positive).** The row leaves the list, stops keeping the header red, and the incident is tagged "False positive"; it comes back if the program does something new.
- **The app follows the service.** With the BruceEDR service installed, its detections fill the Dashboard and Live events and raise notifications, and Allow, Stop one rule and Mark reviewed work on them. "Monitor even when this app is closed", on the set-up page and in Settings, installs the service from the app.
- **Closing the window asks** while the app monitors: keep monitoring in the tray (the default), stop monitoring and close, or cancel.
- **Vault files in the inspector**: the files containment moved to the vault for the selected process, with "Restore files". `BruceEDR.exe --vault list` and `--vault restore <id>` work with no engine running.
- **Check this PC**, on the set-up page and in Settings, runs the doctor's read-only checks inside the app.
- **The incident and audit logs roll over** at `telemetry.maxFileMegabytes` (64 MB by default), keeping `telemetry.keepFiles` (5) older files; the audit chain carries on across them. `--doctor` checks their size.
- **`BruceEDR.exe --purge`** removes BruceEDR's data from the PC (app data, ProgramData, logs, triage, and the vault only with `--include-vault`), after listing it and asking. It keeps the config and the program files.
- Rule fields `browser`, `signedProgram` and `installedProgram`, which judge a program by its file and signature, never by its name.
- Settings > Interface: "Show a notification for new detections". Settings > Alert forwarding shows whether the Forwarder companion is installed.

### Changed

- **Beaconing** is scored once per process, and who runs the program decides the points: nothing for a Windows component or a signed program installed where only administrators write, 15 for a signed program in a folder users can write, 35 for anything else and always for a shell or script host. Firefox with DNS over HTTPS, sync clients, Spotify and Windows services no longer reach a verdict on this alone.
- **"Outbound after staging an archive"** needs something to have been collected first, so installers, pip, Chocolatey and `curl -o` no longer score it; stealers that collect, stage and send still do. Archives in a staging folder count once per process (15 for a signed program, 30 otherwise).
- **A browser is no longer scored for the names its user visits** (paste sites, file drops, dynamic DNS and tunnels, long or random labels). A program that only has a browser's name still is.
- Writing a Run value scores 25 for a signed program (40 for unsigned, 50 for a shell or `reg.exe`). `c2-framework-default-port` drops 7777, 8081 and 9001 and scores once per process. Signed, installed VNC software is not scored for its own modules. Extracting an archive is no longer scored as collection. A signed program registering its own per-user COM servers is not scored.
- A signed launcher (Steam, a game launcher) opening a program it started for its overlay is not scored as injection, unless that program is a Windows program or a script host. A signed, installed program reading credential stores (a backup agent, a scanner not on the vendor list) is counted once: it can warn, not contain, on that alone.
- **One list of programs that run whatever they are given** (shells, script engines, interpreters, proxy programs and the administration tools: reg, schtasks, sc, netsh, vssadmin, wbadmin, bcdedit, wevtutil, net) is never relieved for being signed and installed, never allowed and never excepted as a whole. Allow on one of them offers to stop one rule instead; "Trust signed apps" on the set-up page is now "Allow signed apps" and leaves them out, and its per-program mark reads "Allowed (never scored)".
- **Notifications** appear only while the window is minimized or in the tray, at most one per program every 10 minutes, with a burst summed up in one "N more detections".
- **Turning on enforce mode while monitoring** lists the processes shown as "Would contain" and asks whether to contain them if they act again, leave them as reported, or allow or except them first.
- **Trusted publishers on page one** of the set-up screen: the publishers the first-start scan found are named there and saved only once they were seen.
- **The installer selects the antivirus bridge (AvBridge)** on a fresh install, so the shipped config's Microsoft Defender detections and antivirus second opinion work out of the box. An upgrade keeps each companion feature as the PC had it.
- **A quieter start**: no checkRevocation advice at every start (the doctor reports it), no companion hub lines unless a companion connects, one actionable antivirus bridge line, and one line per config reload that says what changed.
- Integrations says when a feature needs a companion that is not installed instead of "switched off", and the Dashboard health row leaves out the antivirus queue without the bridge.

### Fixed

- **Two detection holes**: a shell, script engine or proxy program (PowerShell, rundll32) writing into another process, or holding stealer strings in memory, scored nothing, because these programs are signed and sit in System32.
- **One Allow could switch off detection for every script on the PC**: an allow entry for a shell, script engine or interpreter is now refused, in the app and in the config.
- A trusted program that had already exited when its events were scored (a short `schtasks` or `cmd /c` run by a script) lost its trusted-publisher discount; its file is now judged instead, only where only administrators can change it.
- Trusting a publisher, or removing one, while its programs run now applies to them at once.
- **An allow by path and publisher no longer matches a different file put at that path.** Who signed a path was remembered by path for ten
  minutes, so a standard user who replaced a per-user program with an unsigned file was not scored until the memory expired. The engine now
  reads the file's signature itself for each new process an entry names a signer for, and the remembered answer belongs to the file it was read from.
- The first Start trusted every software publisher found in Program Files without showing them.
- `--doctor` said detections reach the Windows event log; they go to `incidents.jsonl` and the audit log. Its install tip now says what the service changes for the app.
- Start refused for a copy unpacked in Downloads now leads with the fix that works (copy the folder to Program Files, or use the MSI).
- Rule challenges count a signer or install condition as identity, not behaviour. Two lessons name the set-up button and the narrow exception as the app now calls them. GETTING_STARTED's stale set-up wording and dashes.

### Known limits

- The audit's activities are modelled event sequences plus a few recorded ones; the lab pass confirmed what is listed in the release notes, not every program in the harness.
- Kept by decision: `7z a -p` over Documents still reaches contain; Windows Terminal's console host seen by name only still warns (#111); a lone unsigned program calling one address on a schedule scores 35 and stays quiet.
- In service mode the Dashboard shows detections from the moment the app opens (no history), and Suspend, Release and End belong to the service.
- A process known only by its bare name when it exits cannot yet be judged by its file, so a warning raised before its image path arrives stays raised.

## [3.10.1] - 2026-12-18

### Fixed

- **Set-up:** the Enforce warning wraps to its last word instead of stopping partway at any window width.
- **Dashboard:** below the width the verdict table needs, the inspector goes under the table, so state chips and first-seen times are no longer cut. FIRST SEEN is wide enough for its time. A long health chip wraps under "Monitor health" instead of shortening the heading, and the filter box says "Filter" when it is narrow.
- **Sidebar:** an unconfirmed service reads "Monitoring unconfirmed", with the full words in the tooltip. The machine card says "set-up open" only while set-up is open. In the compact sidebar the status dot sits inside the machine tile and is no longer clipped.
- **Insights:** the empty-state message wraps instead of ending mid-sentence.
- **API surface:** the Beaconing and Plaintext HTTP captions are short enough to show whole.

## [3.10.0] - 2026-12-17

### Added

- **Education in four modules: Beginner, Intermediate, Advanced and Mastery.** Each has short lessons with check questions, timed incident exercises, a grade and a module certificate. `BruceEDR.exe --exercise --module <name>` plays a module's incidents as one graded exercise; the report and the PDF certificate carry the module's name, and `--verify-certificate` checks module certificates and the starter set's. `--exercise` with no module still plays the ten incidents it always did.
- **13 new incidents, 23 in all.** Beginner: a fake installer from a search ad (11) and a scheduled inventory job on a management server, the second false-positive control (12). Intermediate: persistence hidden inside WMI (13) and DLL side-loading by a signed program (14). Advanced: a UAC bypass then a service that runs as SYSTEM (15), code injected into a trusted program (16) and a trusted updater that drops a second stage (17), each with an obvious answer that fails and a report that says why. Mastery: the whole kill chain on one timeline (18), the needle in a noisy day (19), living off the land only (20), evasion by renamed and masquerading tools (21), two incidents at once (22) and the authorised tester (23).
- **18 lessons.** Five each for Beginner and Intermediate, four each for Advanced and Mastery, about one idea each, written for someone who has never worked in a SOC. Each has three check questions whose explanations say why the other answers mislead, a short glossary and the incidents to try next. `--lessons` lists them, `--lessons <id>` prints one and `--lessons <id> --answers 1,0,2` grades your answers (a pass is 2 of 3). A lesson file with any problem is not loaded and every problem is reported with its file and field.
- **Progress on this PC.** `education-progress.json` in BruceEDR's local app data folder keeps lessons read and passed, the best grade of each incident, module results and rule challenge results. It holds no name, account, host name or path. `--progress` prints it in plain words and says what to do next; `--progress --reset` forgets it.
- **Mastery rule-writing challenges.** Five replayed attacks that no shipped rule scores (`rc-01` to `rc-05`, easiest first). Write a detection rule in the rule JSON format and `--rule-challenge rc-01 --rule my-rule.json` grades it out of 100: it must load through the engine's own validator, flag the attacker's process, leave the harmless look-alikes and a normal developer day alone, not rest on a program name or path alone, say what it detects and carry a sensible score. Three hints help more each time, and `--reveal` shows the reference rule. Nothing you write is executed.
- **Detection rules** for the new incidents, each one a warning on its own: `system-dll-loaded-from-user-writable-folder` (DLL side-loading), `uac-bypass-auto-elevate-hijack`, `wmic-remote-xsl-script`, `certutil-arguments-on-a-renamed-program` and `system-process-name-masquerade`. The local ATT&CK table knows T1574, T1574.002, T1548.002, T1036.003 and T1220.

- **A new desktop look.** A new palette and controls, a 219 DIP sidebar in five groups (Monitor, Investigate, Network, Learn, Configure) with a header that shows where you are and the real monitoring state, a compact icon sidebar below 1080 DIP, one page frame (title and sentence, cards, tags, notices) on every page, a page finder that lists the new Learn pages, and focus rings that stay visible at 200% scaling. Tab positions and shortcuts are unchanged (the saved window state from 3.9.3 opens on the same page); Learn is a new tab on Ctrl+Shift+H. Incident triage keeps its layout and takes the new theme. Every screen was ported to the new design keeping every setting, command, confirmation and safeguard it had.
- **The new BruceEDR logo** in the app icon (taskbar, title bar, tray, Explorer), the sidebar, the installer panel and banner, and the README, with two new page illustrations (Exercises and Set up).
- **A Learn page in the app.** Four module cards with progress, a module page (lessons, incidents, the module exercise and certificate, and for Mastery the rule challenges), a lesson reader with graded check questions and explanations, and a rule challenge page (brief, hints, a rule box, graded parts, confirm-gated reveal). Exercises can play a whole module and earns its certificate; practising one incident never does. Ctrl+K finds modules, lessons, challenges and incidents.

### Fixed

- Microsoft Defender removed education incident 19 as a trojan the first time BruceEDR read it, because one line of its recorded script was a download decoded from base64 and loaded in memory. The line now shows the download-and-run shape the rules need without that text, and a test keeps it out of every shipped replay. A lesson that names an incident that is not installed now only loses its "Try incident" link instead of the whole set of lessons failing to load.
- The desktop app did not start: the rail's icon style was defined after the template that uses it. A test now checks every resource used inside a theme template is defined above it.

### Changed

- The installer and the release ship `Education\lessons` and `Education\challenges` and replace each file by name on an upgrade, as they do for the incidents.
- `--selftest` also replays the five challenge replays.

## [3.9.3] - 2026-12-16

### Added

- **Ransomware: switching off recovery is scored.** Three rules in the core LOLBin pack warn on the command that deletes the volume shadow copies (`vssadmin delete shadows`, `wmic shadowcopy delete`, PowerShell removing `Win32_ShadowCopy` through WMI or CIM, also when AMSI shows it decoded), deletes the Windows backup catalog or system state backups (`wbadmin delete catalog`, `wbadmin delete systemstatebackup`), or switches off boot repair (`bcdedit ... recoveryenabled no`, `bootstatuspolicy ignoreallfailures`). Each scores 50, a warning on its own under either profile, and a trusted signer's discount does not take those points away: vssadmin, wbadmin and bcdedit are all signed by Microsoft. A program that sets off the chain below gets no signer discount at all. Deleting only the oldest shadow copy, and keeping the newest system state backups with `-keepVersions`, are housekeeping and score nothing (#93).
- **Ransomware: a mass rename of the user's documents is scored.** A built-in check counts, per program, the documents under a user folder (outside AppData) that it renames, or replaces with a copy under a new name, and scores 50 when ten go within a minute and either get an extension no document type has (`.locked`, `.enc`) or the same note is left in their folders. A live rename event names only the old file, so the check also learns the new extension when the program opens the renamed file or writes a copy beside it. Backups rotating to `.bak`, safe saves, the Recycle Bin, photo organisers, installers, git, builds and downloads stay quiet (#93).
- **The two together contain.** When the program that renames the documents, or a program it started (up to two levels down), also switched off recovery within an hour, in either order, the engine adds 30 more: 80, the contain score under both profiles (#93). New settings, read when monitoring starts: `detection.massRenameMinFiles` (10), `detection.massRenameWindowSeconds` (60), `detection.ransomNoteMinFolders` (3) and `detection.recoveryInhibitedWindowSeconds` (3600).
- When BruceEDR stops with work it had not finished or confirmed, the incident file says so: one WARN line for each piece, with the trigger `unconfirmed at shutdown` and what was known. This covers containment still waiting for its turn or cut off while it ran, an action an analyst or Scout asked for that had not started, a detection that arrived too late to be scored, and events the Forwarder or the antivirus bridge had not been handed yet, including the Forwarder's own unconfirmed events. The `shutdown complete.` line counts them (`unconfirmed=`) and the signals never looked at (`signalsNotScored=`). After a crash in the middle of a release, the next start writes one such line for each process whose release was never finished (#90).
- The gap a companion reports after the core restarts can be read in the incident file: the core writes the first event number of each run when it starts, and the last one, with how far each companion had been handed the events, when it stops. `docs/COMPANIONS.md` shows how to read it.

### Changed

- Education incident 10 (ransomware) no longer teaches a gap that is closed: the shadow copy deletion warns, and the encryptor reaches the contain verdict at the tenth renamed document, before the ransom note. Its timings, answers and grading are unchanged. The benign developer day replay now also expects the new checks to stay quiet. `docs/FIRST_RULE.md` and the README example now write a rule for `vssadmin resize shadowstorage`, which no shipped rule scores.
- An action an analyst or Scout asked for that was still waiting when the engine stopped is answered at once instead of after 10 seconds of silence. The stop waits at most 3 seconds for its last lines.
- An upgrade keeps a companion service stopped when an administrator had stopped it, as a repair already did (#103). A fresh install, and a companion feature added later, start the service. When it is not known that the service was stopped, it is started: this includes an upgrade from 3.9.2 or earlier, which keeps no record.
- `--scout-test`, the console, the control API and the app's "Test this rule" agree with themselves: when a rule would not run at all, each step is listed as Skipped, not "would run for real" (#104).
- `forwarder.log` no longer writes a warning every 2 seconds while an output keeps failing: at once, then after 1 minute, 2, 4 and so on, at most once an hour (#104).
- The sidebar's tabs announce their shortcut, and headings (the Dashboard headline, the set-up title, the Settings sections) and several unnamed controls are named for screen readers (#105).
- The console line for a warning or contain now shows the verdict's score beside the counted score when a trusted-signer discount made them differ, and every process record in the control API's `/profiles` carries `TrustDiscount` and `VerdictScore` (#96).

### Fixed

- A program opening its own child processes no longer scores as injection (#85). A parent opening a child it started, when the child runs the parent's own file or a file the same publisher signed, is how browsers, Electron apps, updaters, build tools and test runners manage their helpers. A crash handler opening its sibling helpers was excused in replays but never on a live machine, because the kernel's process start names only the file; it now compares the full paths. Children of another signer or of none, processes that are not its child, and a child another program opened with rights that change it are still scored.
- Removing Scout while a Scout lockdown is in force is refused before anything changes, and the installer says why and names the unlock command with its full path, instead of only "Setup Wizard ended prematurely" (#102). A silent removal ends with exit code 1603 and the same text in its log. The installer can only see the lockdown when it runs with administrator rights; started without them it still refuses, and the reason is in its log.
- A companion that refuses a program posing as the core on its pipe says so in its log, with the reason, at once and then at most once an hour (#104).
- When the core stops, a companion that follows the event stream gets the events it had not yet been sent before the goodbye, so a restart gap starts where the core really stopped.
- The Dashboard shows the suspensions on record and the antivirus scan queue while the BruceEDR service is the engine, and says so when the record cannot be read instead of showing none (#88).
- Settings no longer keeps the red "stop it first" line under Clean up after the engine that blocked it has stopped (#89).
- Scout tab: after adding a rule without saving and pressing Reload from disk, the editor no longer keeps showing the dropped rule, and the message says the unsaved changes were discarded (#79).
- On a short window (150% scaling on a 1600 x 900 screen, or a window about 1000 x 634) the last sidebar tab is no longer cut in half at the status box, and the File map's note no longer covers the map (#105).
- Ctrl+K: the search box has the keyboard focus from the first key typed, typing anywhere in the finder goes into the box, and Enter opens what the box says even when typed very fast (#105).

### Known limits

- The installer can show the reason for refusing to remove Scout only when it runs elevated; unelevated it refuses and logs the reason (#102). An upgrade from 3.9.2 or earlier still starts a companion that was stopped, because those versions keep no record (#103).
- The installer's own LSASS handle check during an upgrade still raises a warning: the event names neither the caller's account nor its call stack, so no exemption could be exact (#96).
- The lines written at a stop are not sent to a SIEM, because the link to the companions has closed by then.
- Not done in this release: the installer's Companions icon and Finish tick box (#105). The Scout step of Stop was measured at about 0.1 s in the lab, so it was left as it is.

## [3.9.2] - 2026-12-15

- Tags and badges are squared instead of rounded capsules across the desktop app, including the Process map and File map nodes and their badges, which are drawn in code. The "AI" tag beside Incident triage is gone. Tests fail when a small tag gets a large corner radius again.
- Press Ctrl+K to find a page by name. Page headings and selected rows share one treatment, text contrast is higher, and focus rings are clearer.
- The File map and Process map filters wrap in a small window instead of running off the edge (#92).
- The set-up page's replay list includes the ten education incidents (#95), and the false-positive control among them is labelled BENIGN, not ATTACK.
- The Detection lab clears the previous run's progress line when a file is chosen, hides the empty notes heading, and drops the conversion hint from saved scenarios (#97). Its Stop button writes the same `stop timings:` style line to the app log as the main app (#98).

## [3.9.1] - 2026-12-13

- Scout releases its process watcher while off. Saving a change to Dry run or Armed starts it again.
- When Windows cannot allocate another kernel tracing session, the registry monitor tries the Windows registry event provider. If tracing resources are still unavailable, the app reports the gap and retries after 5, 15 and 30 seconds.
- Exercises has separate full and single-incident choices, direct playback speed controls and guidance for the next action during a replay.
- The Forwarder test waits for the failure report and status update as well as the failure count.

## [3.9.0] - 2026-12-13

- Scout, SIEM forwarding and antivirus integrations now run in separate optional Windows services. The MSI defaults to core only on new installs and selects all three companions on upgrade from 3.8.0.
- The services share one runtime and use the existing configuration. Forwarder picks up webhook secret changes without a restart.
- MSI repair remembers which companions were running. If Windows Installer rolls back the repair, it restores the core service and resumes those companions.
- Scout unlock requires the Scout executable, even when services are stopped. Unlock before removing Scout.
- The desktop app uses the antivirus bridge for scans, hash lookups and confirmed submissions. Sample submission stays off by default. UnpacMe remains disabled.

### Fixed

- After a successful release the Dashboard shows **Released** and stops counting the process as contained (#86).
- When you stop monitoring with processes still suspended, the app tells you how to resume them (#87).
- Self-test replay no longer looks up recorded process IDs on the machine running the test (#94).

## [3.8.0] - 2026-12-13

The detection lab: replay real Windows telemetry, bring Sigma rules, practise incident response against ten timed incidents with a graded report, and look samples up at VirusTotal when you choose to.

### Read before upgrading

- **Sigma rules load by default** from `rules\sigma` beside the agent (`detection.sigmaRulesPath`; blank turns them off). Three small example rules ship with the project; Sigma levels score 5 to 60, so one Sigma rule alone never contains a process. A Sigma file a standard user can change is refused with a warning.
- **Sample lookup and submission are off.** Nothing is sent to VirusTotal or UnpacMe until you switch a service on and store its key; an upload needs a second switch and a confirmation for every file.
- **A new dependency:** YamlDotNet 18.1.1, used only to read Sigma rules.
- The sidebar gains a LEARN section, so a tab position saved by an earlier version is ignored once. `--doctor` has two new checks (Sigma rules, sample submission).

### Added

- **Replay real Windows telemetry.** The self-test, the console's `replay`, the desktop app's replay list and its "Open an earlier session..." viewer accept a `.evtx` event log, a Sysmon or Security `.xml` export, and the JSON lines the OTRF Security-Datasets ("Mordor") ship, plain or zipped (read in memory). Sysmon 1, 3, 5, 7, 10, 11, 12, 13, 14, 22, 23, 26 and Security 4688 become the same signals the live monitors produce; every other event is counted as skipped with its reason. Recordings play on their own clock, a pid handed to a new process is kept as two processes, an export whose clock is a time zone off Sysmon's is corrected (and says so), and the handles Windows itself hands out at process creation are skipped. Checked against one public Security-Datasets recording.
- **`BruceEDR.exe --convert-replay <recording> <scenario.jsonl>`** turns a recording into a replay scenario: how a real attack becomes a regression test.
- **Sigma rules.** process_creation, file_event, file_delete, network_connection, dns_query, image_load, process_access and the registry categories; the modifiers contains, startswith, endswith, all, re, cidr, windash, exists and cased; full conditions. A rule is translated exactly or left out with the reason. Levels set the score, ATT&CK tags become techniques, and the rule's title, description and references show under "why it flagged". `BruceEDR.exe --sigma-report <folder>` lists every rule as loaded or left out; `--selftest` checks Sigma rules and a scenario can expect one (`rule:sigma-<id>:pid=N`).
- **Detection lab page** (LEARN, Ctrl+Shift+L): pick a recording or scenario, see what it held and what was skipped, choose the rules (packs, Sigma, both, or the built-in checks), try Sigma rules from any folder in that replay only, replay it, and read which rules fired on which process, what scored and what was missed; save the run as a regression scenario with a `rule:` expectation for every rule that fired.
- **Education module: ten timed incident exercises.** A phishing macro, an infostealer, living off the land, persistence, a noisy developer build as the false-positive control, a remote access trojan, LSASS dumping, lateral movement, exfiltration and ransomware, played through the real engine on a clock. Acknowledge, triage, contain (six actions), recover or mark a false positive, in the **Exercises page** (LEARN, Ctrl+Shift+E) or with `BruceEDR.exe --exercise`. The end report gives time to detect, acknowledge, contain and recover, dwell time, MTTD, MTTA and MTTR, RTO and RPO met or missed against each incident's stated targets, and a step-by-step walkthrough, each measure explained in plain words and stated to be a simulated lab measurement.
- **A grade and a PDF certificate.** A published rubric (seven parts, 100 points, bands A to F). The one-page certificate carries no name: a machine ID made from a salted SHA-256 of the Windows MachineGuid (it cannot be turned back into the hardware) and a verification code that `BruceEDR.exe --verify-certificate` checks; it catches casual edits, not a determined forger.
- **Live console window**: a dark, monospaced window streaming every event, rule hit, score change and verdict during a Lab replay or an exercise, with pause, follow, copy and clear; it keeps up with a fast replay.
- **VirusTotal hash lookup and upload**, off by default: the key in a file only SYSTEM and Administrators can read (`--set-virustotal-key`) or an environment variable, never in the config or any output; `--lookup <file|sha256>` and `--submit <file> --service virustotal`; "Look up hash" and "Submit sample..." on a Dashboard row; the service state, today's use and "Set key" on the Integrations page. A detection adds points once, above a threshold, together with the local antivirus second opinion; a clean or unknown answer lowers nothing. The public API's limits (4 a minute, 500 a day) are kept on our side.
- **UnpacMe**: settings, a protected key file and a doctor line; not reached in this version (see Known limits).
- Docs: `docs/DETECTION_LAB.md`, `docs/EDUCATION.md`, `docs/SAMPLE_SUBMISSION.md`.
- The app log records where the time goes each time a run or replay is stopped, step by step.

### Changed

- The set-up page counts the Sigma rules beside the rule packs and opens the Detection lab and the Exercises directly.
- Replaying a long recording through the exercise engine reads back only the processes a signal changed.

### Fixed

- Replay recognizes bare Windows-1252 event XML from redirected Windows exports and reports the encoding used. A file with import warnings now fails visibly in the self-test summary.
- The process map no longer gives a process's events to an earlier process of the same pid that had already ended.

### Known limits

- The education incidents are synthesised, not captured: they prove the rules fire on the stated signals. BruceEDR has no rule for mass file renames or shadow copy deletion (#93); the ransomware incident teaches that gap openly.
- Sysmon field names were checked against one public recording and Microsoft's published parsers; a live Sysmon recording is checked in the lab VM. Fields BruceEDR does not carry yet (OriginalFileName, Hashes, registry value data and others) leave the Sigma rules that need them out, with the reason.
- UnpacMe is not reached: its API and its terms on sharing and keeping samples could not be confirmed from its own documentation.
- The lab VM could not reach the cloud metadata endpoint, so only two of the three example Sigma rules were observed live. Live VirusTotal lookup, upload and quota checks have not been run.
- Seven short replays stopped in about 0.12 to 0.23 seconds in the lab VM. The reported slowdown was not reproduced. The app logs each step for further investigation.
- Open issues: #79, #85 to #90, #92, #93, #94, and from the live test of this release #95 (the replay list on the set-up page lacks the education incidents), #96 (the agent warns about the installer opening LSASS during an upgrade), #97 (stale text on the Detection lab page) and #98 (the Lab's Stop writes no timing line).

## [3.7.2] - 2026-12-12

A styled installer, the desktop app reachable from the keyboard and a screen reader, and the fixes from a review of the release candidate.

### Read before upgrading

- **A control API token written in `bruce.config.json` is refused**, and the API does not start until it is removed. That file can be read by every user of the PC. Leave `api.control.token` empty: a new token is written at each start to `C:\ProgramData\BruceEDR\control.token`, readable by SYSTEM and Administrators only. The API also refuses to start when it cannot make that file private.

### Added

- **A styled installer.** The Welcome and Finish dialogs carry a BruceEDR side panel with the shield, the wordmark and the line "Endpoint detection, explained.", and the other dialogs a banner with the shield, in the app's own colours. Both are drawn at twice the size Windows Installer expects, so they stay sharp on high-DPI screens. The licence page has a heading. The artwork is HTML in `installer/art`, rendered to the bitmaps with `python installer/art/render.py`.
- **Keyboard and screen reader access on the maps.** The process and file maps can be walked with the arrow keys, Home and End (Enter folds or unfolds a node), and a screen reader hears each node with its position ("3 of 12"); network map destinations take the keyboard focus and say what they are.

### Changed

- Incident triage playback controls are named for a screen reader, and long titles show in full as tooltips.
- The tab order through the window is fixed, and a screen reader reaches the controls of the page on show.
- The maps keep a readable margin in a small window, and their search and toolbar wrap instead of being cut off.
- Scout's save button says what it does: "Save and arm", "Save dry run" or "Save settings".
- A standard user whose assistant key or incident library folder was refused is told to open the installed app as administrator.

### Fixed

- **Another program's files in BruceEDR's own folders were not looked at.** The 3.7.1 fix that stopped BruceEDR's saved session from being scored skipped every file created in its folders, whoever wrote it. Only BruceEDR's own writes (and the unattributed watcher event of its session save) are skipped now, and a path is resolved before it is compared, so a `..` spelling changes nothing.
- **Microsoft Defender was asked for a second opinion while its service was stopped.** Beside another antivirus, every verdict started MpCmdRun only to hear that Defender is not running, and `--doctor` counted Defender as a scanner that can answer. Both now check that the Defender service runs.
- **A damaged record of suspended processes stopped all later recording.** A file that was read but is not a record (cut short, edited by hand) is now set aside as `suspended.json.corrupt-<time>` (at start-up, or the moment it is found while monitoring), a warning names the set-aside file, and recording carries on in a new file. A file that only could not be opened at that moment is left alone, and `--cleanup` still never acts on a record it cannot trust.
- **An interactive upgrade asked twice for a reboot it did not need.** Restart Manager counted the running service's files as files only a reboot could replace, although the installer stops the service before replacing them. The package now uses the classic files-in-use check, which still names an open BruceEDR window. Upgrading interactively from 3.7.1 or earlier still shows the box once, because Windows removes the old version with the old version's own installer; press OK, no restart is needed (or stop the service first, or install silently). Upgrades from 3.7.2 on do not show it.
- **A repair while the service ran ended in a restart request.** The repair replaced the service's files in use. It now stops the service and its watchdog first and puts them back from the repaired files, as an upgrade does.
- **`--doctor` contradicted itself** about a folder a standard user can change: it now says monitoring from there is refused, as the config check does.
- `--doctor` reports processes the monitoring engine holds suspended as information, and warns only when no engine is holding them, so ordinary containment in enforce mode no longer makes it exit 1.
- **`--doctor` reported a loaded kernel driver as fine for every mode.** The driver accepts connections from SYSTEM only; when the service is not running, the doctor now says that the desktop app and `--console` cannot use it.
- Tests that wait on loopback servers, fake scanners or a wall-clock budget no longer fail at random when many run at once; their checks are unchanged.

### Known limits

- Spoken output from Narrator was not checked (the test machine had no audio), and the app was checked live at 100% display scaling only.
- Windows Installer's own progress line can briefly show unfilled placeholders ("File: [1], Directory: [9]") while it copies files; that text is not BruceEDR's.
- Open issues: #79 and #85 to #90 as in 3.7.1, and #92 (in a small window the File map's search box and last filter run under the edge, and the Process map does not re-fit until Fit is pressed).

## [3.7.1] - 2026-12-12

Safer clean-up and release, recovery that survives a crash, and the Dashboard says when something needs attention.

### Read before upgrading

- **Cleanup no longer runs while BruceEDR is monitoring.** `--cleanup` and **Settings > Clean up** now take the same one-engine lock as monitoring, so neither half (firewall blocks or suspended processes) can undo containment a running engine still depends on. Stop monitoring first; to release one process while monitoring, use the Dashboard. The uninstaller stops the service before it cleans up, as before.
- **Release on the Dashboard only gives back the suspensions this engine made.** A process frozen by an earlier run, or by another tool, is no longer resumed with extra resumes; the message says to stop monitoring and run `--cleanup`.

### Added

- **The Dashboard shows BruceEDR's own health while the desktop app is the engine:** how many suspensions are on record, interrupted releases waiting for a manual check, and the antivirus scan queue (queued and dropped). The sidebar and the status say "Needs attention" when one of them, or an output that is losing events, needs a look.
- **Settings > Clean up shows what it will touch** before it asks: up to five recorded programs, and how many more. The result reports the firewall and the processes separately.
- **A failed `--cleanup` is written to the Application event log** (source BruceEDR, event 1001), so a clean-up that the uninstaller ran without a window can still be seen afterwards.
- **Suspensions left by an earlier run are reported.** When an engine starts and finds processes on the record from a run that crashed or stopped without releasing them (Windows restarts the service five seconds after a crash), it logs a warning that names the way out, and `--doctor` reports them.
- **Stopping reports events not yet confirmed sent.** When a syslog or webhook destination is too slow to finish at shutdown, the desktop app and the service log say how many events were unconfirmed.

### Changed

- **The recovery record keeps every suspension.** It used to drop the oldest records past 512, which could leave a frozen process nobody could resume from BruceEDR; 512 is now a warning shown on the Dashboard.
- **Cleanup checkpoints its work.** Before each resume it marks that process as being released; a clean-up that is interrupted (a crash, a power cut) is not repeated blindly next time, and the process is left for a manual check until it ends.
- Muted text in the desktop app is lighter, for contrast. Long status and set-up messages wrap and scroll instead of being cut off; the Live events filters give the chips more room in a narrow window.

### Fixed

- **Cleanup could lift firewall containment while an engine was still monitoring.** Cleanup now holds the engine lock across both steps; the watchdog waits while it runs and `--doctor` says so.
- **Release could resume a process more times than BruceEDR suspended it**, unfreezing something a debugger or another product held. A suspension is now recorded with the process start time read on the same handle that suspended it, and Release checks that identity.
- **A repeated cleanup could resume a process twice, or drop the record of one it could not check.** Partly finished resumes keep only the count still owed, an unreadable record is left untouched, and a process whose identity cannot be read now is kept for the next cleanup.
- **An antivirus answer could be filed under file contents it did not judge.** The second opinion compares the hash taken at the verdict, the scanner's hash and the file after the scan; an answer about changed contents is reported as not applied and neither scores nor seeds the cache. A detection still stands when the antivirus removed the file after judging it.
- **BruceEDR's own saved session could help contain another program.** A session file BruceEDR wrote to its own data folder was counted as an archive staged near flagged activity, charged to whichever flagged program was active (in the test, a chat app opening its own child processes), and then moved into the vault. Archives in BruceEDR's own folders (its data folder, the vault, triage output and saved sessions) are no longer scored.
- **A refused clean-up used the wording of a second engine** ("to monitor from here instead"); it now says what is monitoring and how to stop it before cleaning up.
- **Hashing for a scan could read past `maxFileBytes`** when a file grew after the size check.
- The console agent and API Studio console dispose their HTTP client.
- Settings: the cleanup result wraps, is announced to screen readers, and is shown in red from the outcome rather than from its wording; when cleanup cannot start, the page says why before asking anything.

### Known limits

- A crash was simulated by ending the service process; a power cut in the middle of a clean-up was not tested.
- Open issues: a program opening its own child processes with full access scores as injection (#85); a released row still reads Contained (#86); no reminder when processes are left suspended at stop (#87); no health row while the service is the engine (#88); a stale clean-up message in Settings (#89); events left unconfirmed at shutdown are not in the incident file (#90).
- The 3.7.0 known limits still apply.

## [3.7.0] - 2026-12-12

Works beside your antivirus and your SIEM, and says whether the PC is ready: BruceEDR now sees the security products on the machine, never contains them, reads Microsoft Defender's detections, asks the installed antivirus for a second opinion, ships SIEM content, and has a `--doctor`.

### Read before upgrading

- **The default enforce playbook no longer firewall-blocks a script host.** The rule `scripting-host-suspicious` now only logs. A firewall block is a rule on the program's path, which every PowerShell and cmd on the PC shares, so one verdict cut all of them off the network. If you rely on that block, order it in your own playbook file.
- **The antivirus second opinion is on by default.** When a process reaches the warn score, its program file is handed to the antivirus already on the machine (through AMSI and Microsoft Defender's command line tool). Nothing leaves the PC, the file is never changed, and a clean answer never lowers a score. Switch: `integrations.scan.secondOpinion`.
- **Microsoft Defender's detections are read by default** and add 40 points to a process they name. Switch: `integrations.defenderEvents.enabled`.
- **The version inside CEF and OCSF events and the control API is now the BruceEDR release** (it was a fixed `2.0.0`). A SIEM search or rule that matched on `2.0.0` needs changing; the shipped SIEM content never did.
- **`GET /api/v1/metrics` now answers as `text/plain; version=0.0.4; charset=utf-8`**, the Prometheus text content type (it was labelled `application/json`).
- **Two config checks are new** and can raise an error on an old file: `telemetry.syslog.port` outside 1 to 65535 and a `telemetry.syslog.appName` with a space. A webhook header that looks like a credential is refused in `bruce.config.json`; use `secretHeader` with `secretFile` (`BruceEDR.exe --set-webhook-secret`).
- **`--cleanup` and the Settings button now also resume processes** BruceEDR suspended (from 3.7.0 on). The Settings button "Remove rules" is now "Clean up".

### Added

- **BruceEDR knows which antivirus you have.** It asks Windows Security Center (and Defender's own status on Windows Server) and shows each product's name and state in the start-up log, the control API (`securityProducts`), the desktop app and `BruceEDR.exe --security-products`. It only reads.
- **Containment never touches another security product.** A shipped, extensible vendor list (`integrations/security-vendors.json`, your additions in `security-vendors.local.json`) names the publishers of well-known antivirus and EDR products. A program with a valid signature from one of them, installed where only administrators can write, is never suspended, killed, firewall-blocked or quarantined, in enforce mode, by Scout or by hand. The verdict is still recorded and the log says why. Trade-off: a vendor's signed program abused for side-loading inside its own folder is reported, not contained.
- **Microsoft Defender's detections arrive in BruceEDR's event stream.** The agent reads Defender's Operational event log and sends each detection and action to every sink with trigger `Microsoft Defender detection`, so a SIEM gets both products in one stream.
- **Antivirus second opinion** with three kinds of scanner: AMSI (whichever product is registered answers), Microsoft Defender's command line tool, and your own command line scanners such as ClamAV (`integrations.scan.scanners`, empty by default). A detection adds `detectedScore` points (default 50) once. Also `BruceEDR.exe --scan <file>` and the playbook action `ScanWithAntivirus`. A scanner program is only started when nobody but administrators can change it, with no shell and a timeout.
- **Syslog over TLS** (`telemetry.syslog.protocol: "tls"`, RFC 5425 framing, certificate checked by default, optional pin).
- **Webhook headers, a secret header and a Splunk HEC envelope.** The secret is read from a file only SYSTEM and Administrators can read, or from an environment variable; it is never in the config, a log, an event or an error.
- **`BruceEDR.exe --test-outputs`** sends one marked test event through every output that is on and says per output what happened and what to fix. **`BruceEDR.exe --set-webhook-secret`** stores the webhook's token.
- **SIEM content** in `integrations/siem/`: Splunk, Elasticsearch, Microsoft Sentinel and Wazuh, plus a generic syslog note and generated sample events for every format. Written from the products' documentation and checked against what the code emits; not run against a live instance of any of them.
- **`BruceEDR.exe --doctor`**, a read-only preflight with a fix under every finding: rights, Windows version, config, folders and their permissions, service and watchdog, event tracing, driver, outputs, control API, Scout, disk space, antivirus products, the vendor list, Defender's log, scanners and the webhook secret. Exit 0 ready, 1 warnings, 2 problems.
- **An Integrations page in the desktop app** (Ctrl+Shift+I): security products, scanners with "Scan a file", and outputs with "Send test event". Settings gained everything the new syslog and webhook options need, including "Set secret".
- **`--cleanup` resumes suspended processes**, exactly those BruceEDR recorded (process id and start time), never one something else froze, and none while an engine is monitoring.
- The three shipped attack scenarios assert the rules that must score in them, so a shipped rule that stops matching fails `--selftest`.
- Docs: `docs/INTEGRATIONS.md` (the map of every integration point, with "add your own" examples that a test loads), `docs/AV_COEXISTENCE.md`, `docs/AV_SCANNING.md`, `docs/SIEM.md`, `docs/CONTROL_API.md`; the README has a "Works with your antivirus and your SIEM" section and a Scout section.

### Changed

- The Dashboard, process map, incident triage and Live events show the score the verdict used (the counted score minus the trusted-signer discount) and say how it adds up.
- In monitor mode a verdict that enforce would refuse or only log reads **Would not contain**, and is not counted under "Would contain".
- The watchdog leaves the service alone while the desktop app or a console agent is monitoring, and starts it again when that engine stops.
- The guides say that monitoring needs a folder only administrators can change (a zip unpacked in Downloads can replay but not monitor), and make `--doctor` step one.
- A webhook that gets an answer other than 2xx reports the first line of what the server said. A TCP syslog server that does not answer is given up on after 10 seconds.
- The Scout adapter picker marks an adapter that is disabled now.

### Fixed

- **A default enforce install could cut every PowerShell on the PC off the network** (the 3.5.0 known limit).
- **The app said "Not monitoring. Nothing is being checked." while the service was monitoring** (#67).
- **A click on a Scout schedule block did not give it the keyboard focus** (#66).
- **The Scout adapter picker was empty while the adapters were disabled** (#68).
- **Saving Settings turned syslog over TLS into plain UDP.**
- **The watchdog restarted a refused service every few seconds** while the app was monitoring.
- **`--cleanup` left suspended processes frozen** after BruceEDR stopped or crashed.
- **A config that does not parse printed a .NET stack trace**; it now names the file, line and reason.
- **Events and the control API named a release that never existed** (`2.0.0`).
- **A rule's pattern could time out on a busy machine and silently not score.** The match is asked once more before the rule is skipped.
- A Defender detection raised by BruceEDR's own scan is reported but not scored a second time.
- Found in the live VM test before release: a click on a Scout block lost the focus again to the page behind it; a closed Scout drop-down showed the option's internal text; the adapter picker offered a network device that had been removed; `--doctor` without administrator rights called BruceEDR's private data folder "not private" and advised deleting it, because a standard account cannot read its permissions (it now says "not checked").
- Smaller app fixes: empty lists say why they are empty, a button that could not be pressed is hidden, tooltips show on greyed buttons, and the stop and crash messages name `--cleanup` instead of Resource Monitor.

### Known limits

- Only Microsoft Defender on Windows 11 was exercised live. Other antivirus products go through the same code (Security Center, AMSI, the vendor list) and were not each tested.
- The SIEM recipes and the ClamAV example were written from product documentation and not run against a live instance.
- A scan sees the program's file, not its memory, and AMSI providers differ in what they judge.
- Defender's AMSI provider answers only while its real-time protection is on. In the live test an AMSI detection of a program file was never seen (Defender's command line tool detected the test file); that path is covered by tests with a stand-in provider.
- Syslog over TLS has no client certificate (mutual TLS) and no CA file setting; a private CA goes in the Windows trusted root store.
- `--doctor` does not start an event tracing session, so it shows there is room for BruceEDR's sessions, not that each will start.
- A process suspended by 3.6.0 or earlier is not in the new record, so `--cleanup` cannot resume it.
- A watchlist `quarantine` entry still adds a firewall block for what it names; naming `powershell.exe` there blocks every PowerShell.
- The Insights hover card and an exported events file still carry the counted score. On the Integrations page only the four second-opinion switches can be changed.

## [3.6.0] - 2026-12-09

Scout: exact-name tripwires that run an ordered schedule of responses, with their own switch, so they can act while the detection engine stays in monitor mode.

### Read before upgrading

- **Scout is off** in a new or upgraded install, and the shipped example rules are dry runs. Nothing changes until you turn it on and arm a rule.
- **An armed Scout rule acts even in monitor mode.** That is its purpose. The status bar, the set-up screen and the tray say so whenever a rule is armed; "Monitor only" no longer reads as "nothing can happen to this PC".
- **Exact names are easy to trigger on purpose.** Anyone who can start a program can rename it to a watched name. Scout has a cooldown per rule and a cap on runs that touch the whole machine per hour, but treat every armed host-level step as something any user of the PC can set off.
- **Custom commands run with BruceEDR's own rights**: SYSTEM under the service, the signed-in administrator in the desktop app. They are off by default, need their own switch and a typed acknowledgement, and the warning is repeated at every start while they are on.

### Added

- **Scout**, a light watcher inside the agent. Per process start it does one case-insensitive lookup of the exact image file name; a match runs the rule's schedule. Rules are off, dry run or armed, under a global Scout mode that is separate from `response.mode`. See `docs/SCOUT.md`.
- **A schedule per rule**, edited on the new Scout tab like blocks in a calendar day: each step has a time offset, the top one runs first, and you reorder by dragging, with Up and Down, or with Alt+Up and Alt+Down.
- **19 actions**:
  - alerting and notification: Log, Notify, MessageUser;
  - DNS and evidence: FlushDns (optionally recording the cache first), CollectTriage, MemoryDump (into the encrypted vault);
  - acting on the matched process: Suspend, Kill, FirewallBlock, QuarantineImage, BlockImage (stops the name from starting again);
  - the user's session: LockSession, LogOffUser;
  - the whole machine: NetworkCut (physical adapters), UsbLock (new USB storage only, never a keyboard or mouse), IsolateHost, PowerOff (virtual machines unless allowed);
  - locking down: RequireUnlock;
  - custom commands: RunCommand.
- **Lockdown and unlock.** Reversible changes are recorded before they are made, survive a reboot, and are undone by a local unlock password (`--scout-set-password`, `--scout-unlock`, or the Scout tab). A change undone by hand is put back, at most five times per change per hour, then Scout stops and says so. A passkey or YubiKey unlock is planned next.
- **Already running processes** are acted on when a rule is armed or the agent starts, except power-off. A per-rule override allows power-off too, behind a four-stage acknowledgement, with an optional immediate power-off that tells no program first.
- **A boot loop breaker**: when a rule has powered the machine off shortly after boot on N boots in a row (1 to 10, default 2), the next boot holds that power-off back, says why, and waits for a re-arm (`--scout-rearm`). Recovery through Safe Mode is documented.
- **Commands**: `--scout-test` (a dry run that executes nothing), `--scout-set-password`, `--scout-unlock`, `--scout-ack-commands`, `--scout-ack-poweroff`, `--scout-rearm`; console `scout status|test|history|unlock`; a read-only Scout section in the control API status and a dry-run route.
- **Example rules** in `scout\starter-rules.json`: credential and Kerberos attack tools whose only use is attack, every rule a dry run. Dual-use admin tools are left out on purpose.
- `--selftest` checks the Scout config and the example rules.

### Fixed (found in the live VM test before release)

- PowerOff now powers off. The privilege structure passed to Windows had the wrong layout, so the shutdown privilege was never enabled and every PowerOff failed with "does not hold the shutdown privilege".
- A PowerOff that Windows refuses no longer counts towards the boot loop breaker.
- The Safe Mode recovery steps in `docs/SCOUT.md` disable only the service: the Task Scheduler does not run in Safe Mode, and the watchdog cannot start a disabled service.
- QuarantineImage and `BRUCE_SCOUT_IMAGE_PATH` now get the program's full path for a live start; the process-start event carries only the file name, so the path is read from the process at match time, checked against its start time.
- The release no longer ships Scout's C# source files in `scout\`; only `starter-rules.json` is copied, and the build fails if anything else lands there.
- When the engine stops, it writes a last Scout status that says so, so an open desktop app stops showing Scout as watching straight away instead of two minutes later.
- Re-applying a lockdown change that was undone by hand is logged at ACTION level (ERROR if it fails), like every other change Scout makes.

### Known limits

- Scout reacts to a process start about a second after it happens, so a fast tool can finish first; BlockImage stops the next start.
- Names only: a renamed binary, a process started under another name, and code injected into another process are not seen.
- The unlock password protects against someone at the keyboard, not against an administrator, who can stop the service.
- A per-program firewall block from FirewallBlock is not undone by the unlock; release it from the dashboard or with `--cleanup`.
- A MemoryDump size limit is checked against the process's private memory before the dump; the file also holds mapped images, so it can be larger than the limit.
- UsbLock was checked in a VM with USB keyboard and mouse (both kept working) but without a USB stick attached.

## [3.5.0] - 2026-12-07

A review of 3.4.6 end to end (a first install with well-known programs, failure cases on a live install, the process model, the
screens, the documents) found that BruceEDR told you things that were not true about itself, acted on the wrong process when a
pid was reused, and flagged ordinary software. This release fixes those, and makes the project teach what an EDR does and why.

### Read before upgrading

- **New installs start on the Neutral profile** (warn at 50, contain at 80). An existing config is kept by the installer, and a
  config that names no `detection.profile` still runs as Aggressive, as before. Set up again resets to Neutral.
- **One engine per PC.** The service, `--console` and the desktop app's Start now exclude each other. If the service is
  running, Start in the app is refused and says so; stop the service first (`sc stop BruceEDR`). A replay still works.
- **A non-elevated desktop app can no longer Start monitoring.** It needs the machine-wide lock the elevated app and the service
  take; the app's manifest already asks for administrator rights.
- **Mistakes in `bruce.config.json` are reported, and some are refused.** A typo in a setting name is a warning that names
  the nearest real setting; a bad word for `response.mode`, `detection.profile`, `telemetry.format` and a few more is an
  error (the agent still starts on the safe value and says so); a reload containing an error is refused and the running
  agent keeps its config. A watchlist entry with no valid `action` is rejected, where it used to be armed as quarantine.
  `BruceEDR.exe --selftest` now checks your config, so run it after editing.
- **An unknown command-line option is refused with exit code 2** instead of opening the desktop app.
- **Scores drop.** One observation now counts once, repeats are capped, and several programs that used to reach "would
  contain" no longer do. If you raised the thresholds to live with that, you can lower them again.
- **Events sent to your SIEM carry more**: incident id, parent, command line (redacted), ancestry, techniques, rule ids, hash
  and process start time. A pipeline that parses events strictly should be checked first.
- **The default enforce playbook has a new rule** that suspends a script host (PowerShell, cmd, wscript and similar) at the
  contain score when it has read credential stores, whoever signed it. It blocks nothing on the network.

### Added

- **The product says what is true about itself.** One engine per PC with a message naming who holds it; health for every
  telemetry source (a source that stops is restarted up to five times, then shown as down); "Not monitoring", "Monitoring
  partly down" and "Engine not responding" in place of a green "All clear"; a start with reduced coverage names what is not
  watched; delivery health for the event log, audit log, syslog and webhook, with one error when one starts failing and one
  line when it recovers.
- **Process identity.** Rows, the console and the API name a process by pid and generation; the API's action route takes
  `?generation=N`. Dashboard rows show **Ended** for a process that has exited. Every analyst action writes a line to Live events.
  Processes already running when monitoring starts are known by name, parent, command line and start time.
- **Detections carry enough to investigate**: see "Read before upgrading". ECS adds `process.start` and `process.entity_id`, OCSF
  adds `process.created_time` and `process.uid`. The export's `incident_id` column is no longer empty.
- **The config loader names what it changed or ignored** (a card on the set-up screen, the event feed, the console start-up
  output, `--selftest`), with documented ranges for every number.
- **`--selftest` checks the config and the safe-process lists, prints dropped scenario lines, and fails a scenario that fed no
  signal.** `--selftest --verbose` prints every reason with its points and the rule behind it, and a scenario can assert
  `rule:<id>` and `no-rule:<id>`.
- **Guides in `docs/`**: `FIRST_HOUR.md` (a guided hour tied to the four replays), `FIRST_RULE.md` (write, prove and test a rule),
  `GLOSSARY.md`, `ARCHITECTURE.md`. Under WHY IT FLAGGED each reason opens to its source, the rule's description and what a
  false positive looks like. Incident triage lists each reason of a step with its own points. The replay banner says what to
  look at. A Guides button on the set-up screen.
- **The screens are joined by pid**: a Live events row, the triage scene, the process map and the tray balloon each end at the
  Dashboard row with Suspend, Release and End. The detail shows PARENT and STARTED, and its text can be selected and copied.
  The result of an action stays on screen beside the buttons.
- A "+N more programs" node on the file map grouped by program; the set-up screen says when the service is monitoring.

### Changed

- **Scoring**: one observation counts once (a built-in check and a rule that read the same event used to add up: a Run value 40
  plus 25, an archive in Temp 30 plus 30, the infostealer replay's first command 190); repeated behaviour scores once per target
  and for three targets per process; traffic from a flagged process adds 5 per address (was 15); reading LSASS memory scores 70
  and may contain alone (was 65, but reached 125 through the double count); web hosting platforms are no longer dynamic DNS;
  a signed program is not flagged for its own storage under either profile (an unsigned one still is); a program signed by
  a publisher you trust is not scored for packing or imports wherever it is installed.
- **In enforce mode, Contained means the process was frozen or ended.** A response that only logged or only blocked the network
  is shown as Not contained, and the tray says "Threat contained" only from what the response actually did.
- The sidebar scrolls; the Dashboard detail keeps the reasons in view; Release is the primary button only for a process
  BruceEDR suspended (it stays available where a firewall block may remain); ended processes are grey; the pid is drawn in a
  legible grey. The first-run and no-rules screens say what is true. A failed start names the log.
- The built-in explainer no longer tells a reader to switch Enforce on, and explains the exfil step as a connection. The
  contain verdict reads "CONTAIN VERDICT" in the Events list (the level in `incidents.jsonl` is unchanged). README and
  GETTING_STARTED open with one "where it is safe to run what" table and say this does not replace Defender.
- The webhook goes through the single outbound client, limited to the configured host. A rule with a regex that matches any text,
  an `equals` with no value, a score that is not a whole number or an `enabled` that is not true or false is rejected, with
  its file, id and reason; the regex budget is 25 ms. Startup problems (a missing config, no rule pack, a rejected rule) are warnings.
- `--install` says whether the service really started and starts the watchdog task it creates.

### Fixed

- **A second engine stopped the first one's event sessions**, which kept showing "Monitoring" while seeing nothing, and the two
  writers broke the audit chain. Containment was reported as done when only a log line or a firewall block had happened, and a
  process suspended twice stayed frozen after "resume".
- **An action on a stale row could end or suspend another program** that had taken the pid. It is now refused.
- **One process's evidence could be scored on the next one to get its pid**, and the process and file maps drew late events and
  verdicts on the wrong process (notepad drawn as the stealer's dropper). Events that arrive before their own start are kept; a
  child is no longer hung under a parent that had already exited; a flagged process that exits stays listed as Ended.
- **A first install flagged ordinary software**: the System process charged for kernel writes to other programs' stores, a signed
  program's crash handler opening its own helpers, Task Manager and the Malicious Software Removal Tool reading LSASS, a browser or
  app reading its own storage. A browser store read by an unsigned copy of `chrome.exe` in Temp scored 0 and now scores 125.
- **BruceEDR called every binary of some vendors' security suites "unsigned"** while Windows reports them valid (a Software
  Restriction Policy flag was passed to the verifier). A signature that could not be checked is now shown as "could not be
  verified", not "unsigned". The publishers the first-start scan ticked were lost after a replay, a stop or reopening set-up.
- A mistyped config key or value, a null or padded allowlist (which trusted nobody), an out-of-range threshold, a null config
  section and an incident log path that could not be written no longer pass silently. A corrupt audit line no longer deletes
  every record after it, and a damaged saved session no longer crashes the maps.
- An empty or unparsable config crashed the service behind a 30 second timeout; it now exits at once with the reason. The
  desktop app swallowed the same window error hundreds of times before crashing; after five it stops monitoring cleanly and
  says what stays suspended.
- **A routine MSI upgrade removed the service and the watchdog task and nothing put them back**, and an MSI install over a zip
  copy kept the older rule packs. The upgrade now restores the service and the shipped content is replaced by exact name.
- The file map grouped by program froze for seconds on a large run, the network map showed a false "geo table is missing"
  error before the first start, the file map of a replay opened on "0 files shown", and Settings could not be reached on a
  laptop-sized window.

### Known limits

- The installer, the single-engine lock, monitor restarts and the new dialogs were built and tested without starting BruceEDR on a
  real machine. See the release notes for what was and was not run in a VM.
- A user-writable install is never trusted by folder, so per-user game overlays and anti-cheat still score. A hash allow on such a
  program dies at its next update.
- Pid reuse cannot be provoked on demand: the late-event cases are covered by unit tests only. A process time check allows two
  seconds of clock difference between the ETW start time and the OS creation time.
- A program that names itself after the folder it reads is still excused for that folder under Neutral. The melted-dropper replay
  still flags only one of its five malicious processes; `docs/FIRST_RULE.md` leaves the rename rule as the second exercise.
- A service that is refused because the desktop app holds the engine lock exits with a failure code, and the watchdog task starts it again every heartbeat interval, logging a critical event each time. To hand the PC to the app, end the watchdog task first (`schtasks /End /TN BruceEDRWatchdog`, then `sc stop BruceEDR`).
- The dashboard shows the raw score while the verdict uses the score minus the trust discount, and in monitor mode "Would contain" is also shown for a verdict that enforce would refuse or only log. `--cleanup` does not resume suspended processes. The `scripting-host-suspicious` playbook rule firewall-blocks the program path of PowerShell and cmd at score 40 and above in enforce mode, which cuts every PowerShell on the machine off the network.
- The kernel driver is in neither package (lab-signed only), and its process-guard checks (lab rows 43 and 44, P13 and P17) have not been run.

## [3.4.6] - 2026-11-24

Two ready-made monitoring profiles, a way to set BruceEDR up again without uninstalling, and an end to
flagging a program for reading its own storage.

### Added

- **Monitoring profiles.** Step 3 of the set-up screen now offers **Aggressive** (warn at 40, contain at
  70) and **Neutral** (warn at 50, contain at 80). Choosing one fills the two scores, which stay editable.
  Aggressive is how BruceEDR has always behaved and is what an existing config keeps: nothing changes
  until you pick Neutral. The choice is `detection.profile` in `bruce.config.json` and applies to a running
  agent without a restart.
- **Set up again** on the set-up screen, for starting over without uninstalling. It asks first, then puts
  the response mode (monitor), profile (aggressive), scores and trusted publishers back to a fresh
  install's, scans what is installed as on a first start, and saves the config you had as
  `bruce.config.json.bak-<date>-<time>` beside it. Yes keeps the programs you marked trusted or untrusted;
  No clears those marks too. Telemetry, the Assistant, API Studio, kernel settings and the watchlist rules
  you wrote are never touched, and a trust mark is only an entry the baseline scan or the Dashboard's Allow
  button made.
- A rule field, **`ownStore`**: `true` under the neutral profile when the file is under an AppData or
  ProgramData folder named after the process itself (or after the folder it is installed in), otherwise
  `false`.

### Fixed

- **A program was flagged for reading its own storage.** Electron and WebView apps keep their cookies and
  logins in `AppData\Roaming\<app name>`, and the browser-store rules took any `Network\Cookies` outside a
  short list of browsers for theft: `Example Bot.exe` reading `AppData\Roaming\Example Bot\Network\Cookies` scored
  40, and its next connection a further 15. The four browser-store rules (saved logins, cookies, Firefox
  credentials, Chromium's local state key) and the built-in credential-store check now skip a program's own
  folder under the neutral profile. The same program reading a browser's or another app's folder is still
  flagged under both profiles, and so is a program reading a folder named after a different program.

### Known limit

- The own-folder check is by name, not proof of identity: a stealer that names itself after the folder it
  reads is excused for that folder, which is its own. It never excuses a read of another app's folder.

## [3.4.5] - 2026-11-24

Fewer false positives from everyday software (browsers, Notepad and the other inbox apps), an offline
explainer for incident triage that needs no key, a first-start scan of what is on the machine so each
program can be marked trusted or untrusted, and a first round of work on maps that stall on big runs.

### Added

- **Offline incident explanation.** With no assistant key, or offline, triage can explain an incident
  locally in all five reader styles, from the same steps the cloud path gets. Nothing leaves the machine.
  The five reader styles also carry a role rubric into the cloud prompt, so a "Mom" answer and a "SOC
  analyst" answer differ in vocabulary and detail, not just in length.
- **Baseline scan on the set-up screen.** On start-up the app lists the running process tree and the
  installed programs with who signed each, and lets you mark each one **Trusted** (an `allow` watchlist
  entry: by path when only administrators can write to its folder, otherwise by SHA-256), **Default**, or
  **Untrusted** (a `quarantine` entry: reported in monitor mode, contained in enforce mode). The signers it
  found appear as chips that add or remove a trusted publisher. **On the first start only**, publishers
  that are validly signed and installed where only administrators can write are added to the publishers
  box on that screen; nothing is saved until you start, and you can remove any of them first.
- Empty states with a way out on the process list, the events list and the endpoint list ("No matching
  processes", "Clear filter"), and two entries in the process list's menu: **Explain in incident triage**
  and **Show on process map**. Double-clicking a replay scenario or an incident starts it.

### Changed

- **Catalog-signed Windows files now verify.** Most inbox binaries (`notepad.exe`, `svchost.exe`,
  `cmd.exe`) carry no signature of their own and are signed through a Windows security catalog, which was
  not looked at, so they counted as unsigned. The signer is now read from the catalog.
- `C:\Program Files\WindowsApps`, which denies even elevated administrators permission to read its ACL, no
  longer makes every program under it count as not installed where only administrators can write; the file,
  its package folder and `C:\Program Files` are still checked.
- Windows 11 inbox apps (Notepad, Terminal, Paint, Snipping Tool) start through an alias that hands off to
  the packaged program under `WindowsApps` with the same name. The packaged program is now recognised as
  the app.
- Detection rules: services are watched under `ControlSet001` to `ControlSet009` as well as
  `CurrentControlSet`, and a COM hijack in another user's hive (`HKU\<SID>`) is caught; the scheduled
  task, archive and document rules ignore read-only opens and folder listings; `notepad.exe` and
  `wordpad.exe` join the programs that may write documents to temp folders. That last list is by name, as
  it already was for Word and the browsers.
- Discord PTB and Canary count as Discord (`discordptb.exe`, `discordcanary.exe` and their folders), and
  Discord's local storage folder is a watched credential store.
- Suspicious-import and anti-analysis lists no longer count APIs every desktop program imports
  (`GetClipboardData`, `BitBlt`, `GetKeyboardState`, `IsDebuggerPresent`, `GetTickCount64`,
  `OutputDebugStringA`).
- Maps: opening a group with "+N more" shows at most 250 files; a map on a tab you are not looking at is
  rebuilt when you open the tab instead of on every tick; the radial overlap check is faster; the grid
  behind the map costs the same at any window size. This is a first step, not a fix for every large run:
  Radial still grows with the number of files.

### Fixed

- **Browsers scored for ordinary browsing.** A browser that is validly signed and installed where only
  administrators can write was scored by the DGA and DNS-tunnel heuristics for the CDNs, ad networks and
  cloud hostnames on normal web pages. Its lookups are still recorded for the endpoint inventory and the
  indicator feed. An unsigned copy, or one in a folder a standard user can write, named `firefox.exe` still
  scores, and a real browser that opens LSASS or reaches an indicator domain still flags (tests cover all
  three). Managed CDN and cloud zones (CloudFront, Cloud Run, Azure edge, Akamai, Fastly, Cloudflare's CDN)
  are no longer treated as generated names; developer-tunnel zones are still scored.
- Two processes could become each other's parent when a late start event arrived, or when a recorded trace
  held a loop, which hung the map builder. A node is never hung under its own descendant now.
- A one-slice donut (everything in one category) drew nothing; it draws a full ring. The hover card on the
  Insights charts is drawn last, so rows below it cannot paint over it.
- A process that first appears through an image-load event now has its path checked against the indicator
  feed once; before, the check could be tried on the bare name, fail, and never run again.
- Numbered bullets in the NEXT section of an assistant answer no longer replace its numbered steps.
- "Started by" is hidden on a process with no known parent.

## [3.4.4] - 2026-11-16

3.4.3 did not start on an ordinary desktop. Use this release instead.

### Fixed

- **The elevated desktop app refused to start** ("refusing to use ...TempBruceEDR-assistant-...: ... is owned by
  <your account>, not SYSTEM or Administrators"). 3.4.3 demanded an administrator as owner of every folder the
  app uses, and of the folder above it, but those folders are under your profile and you own them. Your own
  account may now own them. The agent's folders under `ProgramData` still need an administrative owner.

### Known limit

- An elevated desktop app that accepts a folder you own cannot keep your own non-elevated programs from
  changing it. The folders hold saved runs, triage answers and the encrypted assistant key; the link
  and hard-link protections from 3.4.3 still apply to every write and delete.

## [3.4.3] - 2026-11-16

Five high-severity findings from an outside review of 3.4.2 are closed. They are about what the
service does as SYSTEM with files a standard user can influence.

### Fixed

- **SYSTEM no longer follows links under `%ProgramData%BruceEDR`.** The heartbeat, control token and
  saved sessions were written, deleted and re-ACLed by path, so a junction left there by a standard user
  turned them into an arbitrary file overwrite or delete. They now go through handle-verified I/O
  (`SafePaths`).
- **The quarantine vault reads and deletes through one verified handle.** The source path comes from the
  suspect process; it is opened once, checked (no link on the way, a single hard link) and read and deleted
  through that handle. The `File.Move` fallback is gone, and a restore never writes through a linked folder.
- **The elevated GUI no longer trusts or re-ACLs `%LOCALAPPDATA%` by path**, and adds no creator ACE when
  it runs privileged.
- **A user-writable or linked config is refused** by install, the service and the watchdog, and the
  install folder's ACLs are checked.
- **Driver: the process guard's creator exemption is narrowed** to the resume-thread case. The creator of a
  trusted process keeps `THREAD_SUSPEND_RESUME` and loses VM write, create thread and the other rights. The
  lab rows 43 and 44 and checks P13 and P17 still need a run in a test-signed VM; the driver is not in the
  MSI or the zip.
- Reading a file's hard-link count used the wrong struct layout (a fresh file read as 458752 links), which
  would have made the vault refuse every file on Windows. Caught by the full suite on Windows before release.

## [3.4.2] - 2026-11-16

Monitor mode was far too eager on an ordinary workstation. An antivirus, a network monitor, a
wallpaper program and a browser climbed into the thousands within minutes, every console host
was flagged, and every program signed by a publisher outside the trusted-publisher list was shown
as unsigned. Scores now add up once for each thing a program did, signed software that an
administrator installed is not scored for doing its job, and a program you trust can be allowed
from the Dashboard.

### Added

- **Allow a program from the Dashboard.** Select a process and press **Allow**: it is no longer
  scored and leaves the list. The button writes a watchlist entry with the new `allow` action,
  by path when only administrators can write to the program's folder, or else by the SHA-256 of
  the file as it is now (allow it again after an update). Undo it on the Watchlist tab. An
  `allow` entry has to name one exact file, a full path with no wildcards or a hash; a name or a
  command line is refused, since any program can take a name. A changed watchlist now reaches
  idle processes too, so an allowed program leaves the list within a couple of seconds, and a
  process that is actually suspended stays listed until it is released.

### Changed

- **Opening another process scores once per target, for three targets at most.** Every event
  scored 25 points, so an antivirus or a network monitor that opens every process with full
  rights reached thousands of points in minutes. Duplicating a handle (how browsers and Electron
  apps run their helpers) no longer counts as injection, except out of LSASS, and a program
  writing into a copy of itself that it started (`chrome.exe` and its renderers) is not scored.
  Writing into a child of another image, the way hollowing starts, still is.
- **Traffic from a flagged process scores once per address, for three addresses at most.** Every
  connection scored 15 points, so a browser that one false positive had flagged climbed with
  every page it loaded.
- **Who signed a program now counts.** A program with a valid signature from any publisher,
  installed where only administrators can write, is not scored for opening other processes, for
  strings in its memory, or for packing and imports in its image. One that is only signed, or
  only installed there, is scored as before. A process Windows runs protected (PPL) is not
  scored at all: only Windows and signed security software can be one, and containment already
  refused it.
- The Dashboard's **SIGNATURE** line (was TRUST) names the signer: "signed by ...", "unsigned"
  or "protected process". It said "unsigned" for every program signed by a publisher outside the
  trusted-publisher list. A process that was running before the agent started now gets its full
  path from the same lookup, so it can be allowed by path.
- The title bar matches the app: its caption, text and border colours on Windows 11, and the
  dark title bar on Windows 10 (20H1 and later).

### Fixed

- Console hosts were flagged for opening their own console's programs. Starts and stops are
  handled ahead of other telemetry, so a `conhost.exe` that served one command had exited before
  its events were scored, and an exited process was never recognised as part of Windows. It is
  now recognised from its own path.
- Words any program that handles text can hold ("exfil", "keylog", "stealer" and a few API
  names) no longer score as memory strings on their own: a stealer-specific string or a YARA rule
  has to be among the hits, or three of the common words together. They were found in git, grep,
  a chat client and an AI coding tool reading this repository.
- An uninitialised data section (`.bss`, which takes no room in the file) was reported as a
  packer's empty section, which put every MinGW build at "packed", git and grep included. Only an
  executable section with no file data counts now.
- `crypto-wallet-file-access` matched any folder named after a wallet, including the wallet
  programs' own install folders. It now matches the folders the wallets keep their data in, and
  never a program file (`.exe`, `.dll`, `.node`, `.pak`, `.asar`).
- The desktop app saved each run even with `telemetry.saveSessions` off, and a run it had just
  saved did not appear in the source picker until **Earlier runs** was pressed.
- The shortcut hint in Settings said `Ctrl+1` to `Ctrl+8`; it is `Ctrl+1` to `Ctrl+0`.

## [3.4.1] - 2026-11-14

The desktop app now shows what a run did, not only what it scored: a process map and a file map
you can read at a glance, Insights charts, and every run saved so it can be opened again. A
program that deletes itself after it ran (a melt) is found and shown.

### Added

- **Process map.** Who started what, as a mind map you can pan, zoom and fold. Anything flagged,
  or that made or removed a file, is lit up. Three layouts: **Outline** (one row per process,
  indented under its parent, readable however deep the chain), **Flow** (left to right) and
  **Radial** (the mind map). A time slider scrubs the tree back to how it looked, with a play
  button; search takes a name, a command line, a path or a pid. Click a process for its command
  line, why it was flagged, what it started and the files it touched.
- **File map.** What was made, run, renamed and deleted, grouped by what happened to it, by program
  or by folder. Melted files drip, files that ran and were then deleted are marked, and a file's
  detail lists who made it, who ran it and who deleted it, with the times. Browser caches and
  other constant churn start hidden.
- **Insights.** Six views of the same run: activity over time, a heatmap by kind of activity,
  process lifetimes, top processes (by files, network or score), what became of the files and
  what kinds there were, and where connections went.
- **Earlier runs.** Each run is saved when monitoring stops (`telemetry.saveSessions`, on by
  default; `telemetry.sessionsPath`; `telemetry.sessionsKept`, default 30). Every screen has a
  source picker for the live run, a saved one, or a file from another machine, and replaying a
  recorded scenario fills the same screens. The files hold command lines and paths, so the folder
  is locked to SYSTEM, Administrators and the account that ran the agent.
- **Delete and rename telemetry.** Two new signal kinds, `FileDelete` and `FileRename`, from the
  kernel file provider (delete, rename, and a file opened delete-on-close) and from the folder
  watcher. The activity model turns them into melts: a program that deleted its own file, a
  file deleted by a program it started, and one that ran and was deleted by anything within ten
  minutes. No shipped rule scores the new kinds yet, so a melt is shown, not blocked; a rule can
  match on them (`kind`, `filePath`). Checked live in a Windows 11 22H2 lab VM: a copy of a
  program run from Temp and deleted by a `cmd.exe` it started was found as a melt, with its
  creator, runner and deleter named, and renames, deletes and a delete-on-close file all
  appeared with their paths. Windows 10 was not run.
- The kernel's file-open events now say when the open is of a directory (`detail` `dir`). The
  activity model ignores those, so folders a program lists are not listed as files. A temp file
  one process makes and removes within two seconds, of a kind nobody runs or reads, starts hidden
  as churn, as does the probe file PowerShell writes at every start.
- **`melted-dropper` replay scenario**: a script on a mounted disk image drops a payload, which
  calls out and drops a second program that persists, reads the browser's logins, stages an
  archive, renames the user's documents and uploads; the payload is then removed by a
  `cmd.exe` it started, a third program deletes itself on close, and an installer is deleted
  after it ran. Synthesised, with documentation-only addresses.
- A grouped sidebar (Investigate, Monitor, Network, Configure) with section headings and a
  count on each entry that has something to look at. `Ctrl+1` to `Ctrl+0` switch screens and
  `Ctrl+,` opens Settings.

### Changed

- The set-up screen has an **Earlier runs** button, so a saved run can be opened without
  starting anything.
- Search boxes showed no text while typing (the text area had no height left in a 30 px box);
  fixed for every search box in the app.
- Chart axes step in whole numbers, and the donut legend has room between its entries.

## [3.4.0] - 2026-11-14

The kernel minifilter, finished: trusted programs, renames and links, a process guard that keeps
other programs out of a trusted one, and refusals the agent can see. Enforce mode no longer
touches the processes Windows needs to keep running. The driver passed its 49 lab scenarios and
two unload checks in Windows 10 21H2 (under Driver Verifier) and Windows 11 22H2 VMs, and the
agent service drove it end to end in both; it is signed with a lab certificate only, so
production still needs a Microsoft-signed build.

### Changed - read before upgrading

- **Containment refuses Windows' own processes.** Automatic and analyst suspend, firewall block
  and kill now refuse pid 0 and 4, the agent itself, any process running protected (PPL, which
  only Windows and signed antivirus engines can do), the Windows processes the watchlist already
  protects, and the programs on the new safe-process lists. A name or list entry counts only for
  the real file (its folder only administrators can write) and for the instance Windows started:
  svchost when the protected services.exe started it, the rest under a service account. A copy a
  user starts, and could hollow out, is contained as before; the user's own shell programs
  (explorer, sihost and the like) are the exception, refused by name and path. The verdict is
  still recorded and triage and the webhook still run; the log says what was refused and why. In
  two lab VMs, enforce mode suspended csrss, svchost and the Defender engine within minutes,
  after which no program could start; with the guard, both ran 25 minutes in enforce mode
  without a hang.
- **The driver and the agent speak protocol 2.** The agent refuses an older `BruceFilter.sys`
  (logged, enforcement unavailable) rather than switch on a driver that denies every process.
  Build and install the driver from this release.
- **The agent connects only as the service.** The driver's port now admits LocalSystem alone;
  the console run as an administrator logs that it was refused.
- **The kernel guards eight named stores** (`chrome`, `edge`, `firefox`, `electrum`, `exodus`,
  `discord`, `discordptb`, `discordcanary`), each by the store's own folder; Discord's PTB and
  Canary builds keep their tokens in folders of their own. `\exodus\` matched Exodus's install
  directory and would have kept the wallet from starting; it is now `\exodus\exodus.wallet\`.
  `\discord\leveldb\` matched nothing Discord writes; it is now `\discord\local storage\leveldb\`.

### Added

- **Safe-process lists** (`safe-processes\*.json`, `response.safeProcessesPath`): programs
  containment leaves alone while detection still reports them, by full image path, never by name.
  A list file a standard user could edit is not loaded, and script hosts such as `powershell.exe`
  and `rundll32.exe` are refused outright. The shipped lists cover WMI, Windows Search, Optimize
  Drives, the UAC prompt, VMware Tools, Hyper-V management and the WSL service.
- **Trusted programs.** Each store's owner is trusted for that store when HKLM App Paths or its
  machine-wide install folder (Edge registers no App Paths key on some builds) places it where
  only SYSTEM, Administrators or TrustedInstaller can change the file or the folders above it.
  `detection.kernelTrustedImages` adds programs, for chosen stores or all of them, under the
  same rule; `detection.kernelExemptStores` leaves stores unguarded. Both reload live,
  and the log names every store left with nothing trusted.
- **Renames and hard links** onto a guarded store are refused, and so is renaming the store's
  folder or a folder above it.
- **The agent notices when the driver goes away.** If BruceFilter is unloaded, detached or its
  port closes, the agent logs a WARN system event that kernel enforcement is off and why, then
  reconnects (5 s, doubling to 5 min) and pushes the policy and blocking state again, instead
  of going quiet.
- **While blocking is on, `fltmc unload` and `fltmc detach` are refused** (`STATUS_FLT_DO_NOT_DETACH`).
  A service stop still unloads it, and an administrator can still switch blocking off as SYSTEM;
  `lab.ps1 uninstall` now resets the driver first.
- **The process guard.** While blocking is on, a program not trusted for a store can no longer
  reach into one that is: a handle to a trusted process, or to one of its threads, loses the
  rights to write its memory, create threads in it, copy its handles, set its information,
  suspend it and set a thread's context. Termination, memory reads and queries stay. System,
  protected processes, the agent and the program that started the trusted one keep every right;
  without that last exemption Explorer and Task Scheduler could not start a trusted program. A
  program that starts the browser itself can still write into it before it runs
  (`kernel/BruceFilter/docs/process-guard.md`, residual 1). Each restriction is an ACTION event;
  it is not scored, since debuggers and task managers ask for the same rights. The driver is now
  linked with `/INTEGRITYCHECK`, which these callbacks require, and `build.ps1` fails a build in
  which a Filter Manager release is compiled as a tail call: Driver Verifier reads that as a
  leak, which stopped a lab VM twice during development.
- **Every refusal is an event**: ACTION, with the process, its image, the store and the path, at
  most once a minute per process, operation and path.
- **A refusal is also detection evidence.** Each store refusal reaches the detection engine as a
  `KernelRefusal` signal (one per process and store a minute), so a stealer the kernel kept out is
  scored (+40 per guarded store, T1555.003 / T1539 for browsers, T1555 / T1005 for wallets, T1539 /
  T1552.001 for Discord), correlated with a staged archive like a credential read, and contained
  by the playbook in enforce mode. It is never excused by process name: the kernel judged the
  image path. A refusal for a name the driver could not resolve scores +10. Monitor mode scores
  and records the incident and contains nothing.
- `kernel/BruceFilter/build.ps1` builds the driver from the WDK NuGet packages, without the WDK
  installer: compile at `/W4 /WX`, driver code analysis, InfVerif, Inf2Cat, and user-mode tests
  of the decision code the driver runs (340 checks). A `driver` CI workflow runs it.
- **A VM lab for the driver** (`kernel/BruceFilter/lab`). `lab.ps1 prepare` signs and stages a
  package with a lab certificate; in a test VM, `testsigning`, `install` and `test` load the
  driver and run 49 scenarios through it as SYSTEM, from a trusted and an untrusted copy of one
  program: opens, streams, junctions, symlinks, 8.3 and custom short names, opens by file id
  (including the recheck after the open), copies, deletes, links and renames, a shadow copy and
  SMB loopback, starting the trusted copy and reaching into a running one, each refusal checked
  against the exact operation the driver reports. Two more checks confirm `fltmc unload` and
  `fltmc detach` are refused. Driver Verifier and an end-to-end run with the agent service are
  one command each.

### Fixed

- **A name the driver cannot read no longer means allow.** Opens are decided on the opened
  name, 8.3 aliases are expanded, and an open by file id is checked again once the file is
  open, and cancelled if it is guarded. A name unresolved even then is refused unless the
  program is trusted for every store.
- The guarded folder itself was open to everyone, so it could be listed, or moved away with
  everything in it. It is guarded too now, whatever stream (`Exodus::$INDEX_ALLOCATION`) or
  trailing separator the open names it with.
- The INF had a made-up class GUID and failed InfVerif. It now follows Microsoft's minifilter
  layout: the driver store on Windows 11 24H2 and later, the old layout before.
- **A stream on a folder inside the path hid the store** (found in review). NTFS opens
  `...\Exodus::$INDEX_ALLOCATION\exodus.wallet\seed.seco` and `...\Exodus:$I30\...`, and only a
  stream on the last component was stripped, so the fragment never matched. Fragments are now
  matched component by component, each name ending at its first colon.
- **A short name hid the store** (found in review). Since Windows 10 1903 any program with DELETE
  access may give a folder a short name of its choosing, and one without `~digit` was never
  expanded: `...\Google\CH\User Data\` no longer carried the Chrome fragment. Setting a short name
  on a store or a folder above it is now refused like renaming it. A short name given before
  blocking was switched on still hides the store; see the driver README's limits.
- **Blocking was off for a moment on every policy change** (found in review). A commit copied the
  whole staged policy, whose blocking flag is off, over the live one and then switched the flag
  back, while every open read that flag without a lock. A commit no longer writes it.
- **Refusal reports were lost in bursts.** The driver drops a report that finds no read waiting,
  and the agent and the lab harness kept one. Both keep eight now: in the lab VMs the harness
  received every report (22 of 22 under Driver Verifier, 28 of 28 on Windows 11) where up to a
  third had been lost.
- **Processes that started before the agent had no name** in events and incidents (csrss and
  svchost showed as ""), so name watchlist entries and the pid-reuse check passed them by. Each
  is named from its pid on its first event.
- **Reading another process scored as injection.** The cross-process rule (+25 per target,
  T1055) counted read-only masks such as `0x410` and `GENERIC_READ`, so WMI, Defrag and VMware
  Tools reached quarantine on a clean lab VM by looking at three processes. It now counts only
  rights that change the target (thread creation, memory writes, handle duplication, DACL or
  owner changes, `MAXIMUM_ALLOWED` and the wide grants). Reading LSASS still scores 60, apart
  from the two readers named in the next entry.
- **Windows' own processes no longer reach quarantine on a clean machine.** In enforce mode the
  guard kept csrss, svchost and the antivirus alive, but the verdicts were still false and the
  processes outside the guard (WmiPrvSE, conhost, Widgets) were suspended. The causes, each fixed
  at its source:
  - **Verified Windows components** (`Security/PlatformImages.cs`). A process counts as one when
    its image is the component's own file in the component's own folder and no account other than
    SYSTEM, Administrators or TrustedInstaller can write it or anything above it, and the
    process is the instance Windows started (a service under a service account, svchost started
    by services.exe), since any user can start such a file and hollow it out; the name alone
    counts for nothing. The cross-process rule does not score such a process (csrss opens every
    new process with full rights, svchost and lsass duplicate handles, conhost asks for
    `MAXIMUM_ALLOWED`, the System process is pid 4), and the genuine WMI provider host and
    Defender engine (MsMpEng, NisSrv) are not scored for reading LSASS with a read mask. Writing
    to LSASS, or any other process, is scored whoever asks. Rule packs reach the same check
    through the new `platform` field. The table holds services of the system only; powershell,
    cmd, rundll32, mshta and the other programs that run whatever they are given are not in it.
  - **Process names lost their extension.** The registry and process-access monitors report
    `svchost`, the kernel and the rule packs say `svchost.exe`, and the last signal to arrive
    decided whether any exclusion by name held. Names are normalised on entry.
  - **Opening a Run key scored as persistence.** `RegCreateKeyEx` opens an existing key, so
    sihost and the driver installer "created" `Run`, `RunOnce` and `RunNotification` (the
    builtin rule matched any key that starts with `Run`). Only a value written into a Run,
    RunOnce, RunOnceEx or RunServices key scores now, in the builtin rule and in both pack rules.
  - **Opening a folder scored as a drop.** The Startup folder itself, and the Tasks folder when
    the Windows Search indexer or the Task Scheduler's svchost reads it, no longer match
    `startup-folder-drop` and `scheduled-task-xml-drop`; a file inside them still does.
  - **WebView2.** The genuine runtime reading its host's cookies and Local State under an
    `EBWebView` folder (Widgets, Search and the Start menu on Windows 11) is not scored.
  - **The memory scan matched the operating system.** `SetWindowsHookEx`, `GetAsyncKeyState` and
    `keybd_event` are exports of user32.dll, so every process with a window held them in
    unmodified image pages, and any process another rule had scored 20 gained +40. The scan now
    skips image pages that have not been written and files mapped read-only. Hits are written to
    the incident text defanged (`s[t]ealer`): the log held the very strings the scanner looks
    for, so every reader of it (VMware Tools copying it out of a guest, the desktop app, a
    shell) was flagged in turn.
  - **The agent no longer scores itself.** Its triage files in `Windows\Temp` and the IOC list in
    its own memory scored the agent as a staging, stealing process.
- **Reload from disk could crash the desktop app.** In Settings and Watchlist it read the config
  file without catching a syntax error, so a bad edit on disk threw on the UI thread. It now says
  "Reload failed" with the reason, and "Reloaded from disk." when it worked.
- **The set-up screen saved thresholds Settings would refuse.** Warn at must be 1 to 99 and
  contain at above it and at most 100; the set-up screen now checks before it saves or asks
  about enforce mode, and shows its errors in the error colour.
- **Settings checks the syslog port and the webhook URL** when those outputs are on: a port from
  1 to 65535, and a full `http://` or `https://` address.
- Settings: a failed firewall-rule cleanup shows in the error colour; Open app log and Open config
  file say when the file does not exist yet instead of doing nothing; removing the assistant key
  says so when the key is still there; the save message names kernel blocking among the settings
  that apply live.
- The desktop app says "Event copied." or that the clipboard is busy, as the other copy commands
  do, and shows refusals ("Could not...", "Actions are off...") in the error style.
- **Deleting an incident or clearing the history** no longer crashes on a storage error, and no
  longer empties the list as if it had worked: it says the delete failed and keeps the list.
- The console's `surface` takes `surface pid:1234` as its help says, and rejects an invalid pid
  instead of listing every endpoint; `vault restore` accepts a quoted destination path.

## [3.3.0] - 2026-11-14

A UX pass over the desktop app, Incident triage, and two fixes in the engine.

### Fixed

- **Analyst Suspend, Resume and End now check the process name before acting.** Automatic
  containment already refused a pid that had been reused; the analyst path (desktop app,
  console and control API) acted on the bare pid. A row that outlived its process could end
  whatever had taken the pid since. Host-level tests cover it against a real child process.
- **Telemetry queued behind a process's stop is scored on that process.** Starts and
  stops are applied ahead of queued telemetry, so under load a stop could overtake the
  process's last events, which then opened a fresh profile under the same pid and split the
  evidence: a burst of the infostealer trace left powershell.exe at 575 without its
  start-time reasons, against 765 in order. Events stamped at or before the stop now reach
  the exited process, even after a new process has taken the pid; newer ones still start
  clean. A verdict on an exited process is recorded but contains nothing, and takes no
  signature discount from the pid's new owner.
- Scores are not capped at 100, so the detail panel no longer shows "765 / 100".
- Row severity follows the configured contain threshold instead of a fixed 70.
- Tooltips, context menus and the watchlist pickers were stock light controls on the dark
  theme; the pickers' selected value was close to unreadable.
- API surface had no column headers; its endpoint count was the display cap, not the total.
- Settings refuses warn and contain thresholds the config would silently clamp, and says why.
  It also lists the correct shortcuts (Ctrl+1 to Ctrl+8).
- Event counts, the status bar and the coverage view reset properly between sessions.
- `publish-release.ps1` fails if the zip has backslash entry names. Under Windows PowerShell 5.1
  the .NET Framework zip API still writes them, so run the script under PowerShell 7 (`pwsh`).

### Added

- **Incident triage**, first in the sidebar. Every detection, live or replayed, is kept in a
  library (the latest 100). Pick one and a log line, and the attack plays back as a scene on a
  mind map: the process in the middle, its ATT&CK stages around it, each step lighting up in
  order while a model explains it in plain English. The reader sets the tone: Teacher, SOC
  analyst, Network security engineer, Executive or Mom. One answer is generated per detection
  and reader and kept; Refresh asks again.
- **Assistant**, folded away at the very end of Settings: an API key for Claude, Gemini, Grok or
  OpenAI, encrypted with Windows DPAPI for the current account. Requests go only to the chosen
  provider's fixed endpoint over HTTPS, through the agent's single HTTP client (same DNS pinning
  and TLS checks, redirects refused). User names, the machine name, secrets and long encoded
  blobs are removed first (on by default), and log text cannot close the evidence block it is
  quoted in.
- **Replay a recorded attack** from the set-up screen: a shipped trace plays through a real host
  in about twenty seconds, with no monitors, monitor mode forced, auto-kill off, no memory or
  image scanning, and analyst actions disabled. A banner and a REPLAY badge say so throughout.
- Dashboard: an activity timeline by severity, sparklines, a score ring with the warn and
  contain thresholds marked, the process lineage as a chain, and named ATT&CK chips that open
  the MITRE page.
- Coverage: a matrix of every catalogued ATT&CK technique by tactic, shaded by rule count, with
  techniques seen on this host in red and gaps left dark. The list view is still there.
- Network map: Miller projection instead of a stretched plate carree, glowing markers, country
  labels, a pulse on threat markers, and arcs from the country of the Windows region setting.
- Sidebar icons with live badges, a status card, toasts for action results and view transitions.
- A save bar pinned to the bottom of Settings.
- A two-column set-up screen.

## [3.2.0] - 2026-10-08

BruceEDR no longer goes live by accident. Double-clicking the agent used to start a live
console session that scored, suspended and firewall-blocked real processes on a workstation
straight away. Now nothing is monitored until someone presses Start, and even then the default
is to watch and report, not to act.

### Changed - read before upgrading

- **Monitor mode is the default.** New `response.mode`: `monitor` detects, scores and logs, and
  for every verdict logs what enforce mode would have run (`monitor mode, nothing done; enforce
  would run ...`). It never suspends, firewall-blocks, quarantines, kills or isolates on its own.
  `enforce` runs the playbook as before. Anything other than an explicit `enforce` is treated as
  monitor, and the setting reloads live. **A config without the key now runs in monitor mode:
  set `"mode": "enforce"` to keep automatic containment.** Actions an analyst takes by hand are
  unaffected.
- **Double-clicking `BruceEDR.exe` opens the desktop app instead of starting the agent.** The
  live console agent is opt-in with `--console`. The Windows service is unaffected.
- **The desktop app opens on a set-up screen** (response mode, trusted publishers, scores) and
  builds nothing until **Start**. **Stop monitoring** in the status bar returns to set-up. A
  config that exists but cannot be parsed is reported and blocks Start, as the console refuses
  to start on it.
- **Release layout:** `BruceEDR.Gui.exe` now sits next to `BruceEDR.exe`. In the old `gui\`
  subfolder the app looked for a `bruce.config.json` that was not there and silently ran on
  built-in defaults with no rule packs.

### Added

- **MSI installer** (`BruceEDR-v3.2.0-win-x64.msi`, WiX 5, `installer/`): installs to
  `C:\Program Files\BruceEDR` with Start Menu and desktop shortcuts to the desktop app. It never
  installs or starts the service. The folder is fixed on purpose (the uninstall clean-up runs
  `BruceEDR.exe` as SYSTEM, so it must live where only administrators can write). Your edited
  config survives upgrades. Any removal, upgrade included, first removes the service and its
  watchdog task if you installed them, so reinstall the service after an upgrade. A full
  uninstall also removes every BruceEDR firewall block, and leaves config, logs and quarantine.
- **`BruceEDR.exe --cleanup`** and **Settings > Remove rules**: remove every Windows Firewall
  rule BruceEDR created, and lift host isolation if BruceEDR applied it. Outbound blocks are
  keyed to an image path and outlive the agent, so an app could stay offline after a
  containment.
- Status-bar badge for the live mode (MONITOR ONLY or ENFORCING); in monitor mode the dashboard
  and threat table say *would contain* rather than *contained*.
- One product version for every assembly (`Directory.Build.props`); the sidebar shows it
  instead of a hard-coded `v1.0`. `publish-release.ps1` reads it when `-Version` is omitted and
  builds the zip and the MSI from one staged folder that has passed the self-test.

### Fixed

- **The packaged desktop app could not start.** Single-file publish leaves WPF's native DLLs
  (`wpfgfx_cor3.dll`, `PresentationNative_cor3.dll`, ...) beside the exe, and the release
  script only ever copied the exe, so the 3.0.0 to 3.1.1 zips shipped a GUI without them. They
  are now staged next to it, and both the release script and the MSI build refuse to package
  without them.
- **Watchlist convictions were missing from the threat table.** The "all flagged" list filtered
  on score, and a watchlist conviction is contained at score 0, so the desktop app's table and
  `list all` never showed the processes an operator had named.
- **A process whose suspend failed was retried on every signal.** Each retry re-ran the firewall
  step (two netsh spawns) and printed a fresh QUARANTINE. Now one attempt per incident per minute.
- **Stopping or closing left suspended processes frozen**, with nothing left to release them.
  Stop and close now offer to resume them (and lift their firewall blocks) first.
- **Switching monitor to enforce never contained processes monitor mode had flagged**: their
  verdict had already set the one-shot gate. Monitor-mode verdicts are recorded as *would
  contain* and re-armed on the switch, so the next thing such a process does is contained.
- The tray no longer says "monitoring" while nothing runs, the dashboard is neutral (not the
  green of "all clear") while stopped, the overlay keeps keyboard and screen readers out of the
  tabs underneath, Start no longer blocks the window, and the status bar fits the minimum width.
- Monitor mode keeps the kernel driver non-blocking even with `kernelBlocking` set, and a reload
  applies the response mode, playbook isolation and kernel blocking before anything that can fail.
- `--uninstall` ends the watchdog task before removing the service, waits for it to stop, and no
  longer fails on a broken config. The clean-up never resets the firewall policy unless a marker
  written by isolation proves BruceEDR changed it: hosts that block outbound by design are left
  alone.
- **A click in the console could freeze the agent.** With QuickEdit on, a selection blocks
  every console write, and the agent writes while holding the lock its detection thread also
  needs. Console mode now turns QuickEdit off and restores it on exit.
- **Console floods.** The console echo is capped at 40 lines a second with a summary of what was
  held back. QUARANTINE and error lines always print, redirected output is never limited, and
  the log sinks still receive every event.
- The MSI build in `publish-release.ps1` always rebuilds and re-validates, so a re-run after a
  failed validation cannot report a stale installer as built.

## [3.1.1] - 2026-10-06

A small follow-up to 3.1.0: one behaviour change you need to know about, a few hardening
fixes from an external review, and CI.

### Changed - read before upgrading

- **Playbook `IsolateHost` is now opt-in.** A playbook that orders `IsolateHost` is skipped,
  with a logged reason, unless `response.allowPlaybookIsolation` is `true` (default
  `false`). Having the action in a JSON file was enough to cut a host off the network, which is
  how a mis-copied playbook locks a fleet out of RDP and WinRM. The shipped default playbook
  never orders it, and the console `isolate` command is unchanged (it still asks you to type
  `yes`). Empty allowlists are still refused by the isolation primitive whatever this flag says.
  If you rely on playbook isolation, fill in `response.isolationAllowlist` first, then set the
  flag. It reloads live, and the reload says so in the log.

### Fixed

- **Control API bearer check** hashes both sides with SHA-256 before the constant-time compare,
  so the compare always sees equal-length inputs and the token length is no longer observable
  through an early return. Wrong-length bearers (short, long, and 10 KB) are pinned to a clean
  401.
- **API Studio `api send` is now paced.** The console built a new client for every send, and the
  rate limit lives on the client, so interactive sends were never throttled. One client is now
  shared for the console session and rebuilt when a reload swaps the safety policy.

### Added

- A startup log line when `allowlist.checkRevocation` is false (the default), and README and
  XML-doc guidance: for production turn revocation on, or pin thumbprints and set
  `allowSubjectMatch` to false.
- `.github/workflows/verify.yml`: runs `tools/verify.ps1` (build, tests, rule validation, scenario
  replay) on `windows-latest` for pushes to main and pull requests.
- Host-level tests that build the real composition and prove the isolation gate and the
  revocation notice, rather than only pinning config defaults. The gate test was
  mutation-checked: with the gate disabled it fails.

## [3.1.0] — 2026-09-09

A hardening release driven by two external reviews of 3.0.0. The headline: **watchlist
containment did not work on a running agent.** The engine issued the verdict; the host
handed it to a playbook that only looks at score and trust, nothing matched at score 0,
and the process the operator had named was never frozen — while its profile sat marked
Contained. The engine-level tests passed; no test crossed the engine/host seam. One does now.

### Fixed — containment

- **Watchlist Quarantine now reaches the containment primitives.** The snapshot carries the
  operator's decision (`ContainmentRequired`), and the host treats it as a floor: Suspend and
  FirewallBlock run regardless of what the playbook selects, and the playbook may still add
  triage, isolation or notification. Covered by host-level tests for both an unsigned and a
  trusted-signed process.
- A containment task dropped by a full response queue no longer leaves the process marked
  Contained; the flag is cleared so fresh evidence re-escalates and containment is retried.
- Suspend and Kill are identity-checked: the pid must still belong to the process named in
  the verdict, so a recycled pid is refused rather than frozen.
- The protected-process guard now covers the shell (`explorer.exe`, `SearchHost.exe`,
  `StartMenuExperienceHost.exe`, `RuntimeBroker.exe`) and the security stack (`MsMpEng.exe`,
  `NisSrv.exe`, `SecurityHealthService.exe`, `MsSense.exe`, `SgrmBroker.exe`).

### Fixed — detection

- **LSASS rules could not see LSASS.** The ProcessAccess monitor emitted only the access mask;
  the target's name was never resolved, so both the builtin and the JSON credential-dump rules
  scored a generic cross-process open. The engine now resolves the target pid (process tree,
  then a live lookup for processes older than the agent) and writes it into `detail` as
  `open-process:lsass.exe:PROCESS_VM_READ|...`, which is what the shipped rules match.
- **`MAXIMUM_ALLOWED` / `GENERIC_*` opens were emitted and then discarded** by the builtin
  rule. They are now scored, and the rule engine expands them to the rights they imply, so
  `desiredAccess in ["PROCESS_VM_READ"]` fires for the documented evasion.
- **Live pid lifecycle.** ETW now subscribes `ProcessStop` (WMI watches deletions too);
  start/stop travel on their own queue drained ahead of file telemetry, so a create flood
  cannot drop the one event that is the PID-reuse barrier. A stop older than the current
  tenant's start is ignored; an exited profile is never built on again.
- **Image paths on the primary source.** Kernel `ProcessStart` carries only a basename; the
  full path is now promoted from the main image's `ImageLoad`, so path and hash watchlist
  entries work on live ETW data instead of only in replay.
- The image-hash cache opens files with `FileShare.ReadWrite | Delete` (it could not hash a
  running image before), never caches a failed read, and keys on length + mtime so a
  replaced binary is re-hashed.
- Off-thread results (memory scan, PE analysis) carry the profile generation they were
  claimed under and are discarded after pid reuse.
- Negative rule scores are now a persistent allowance: the credit past zero is banked and
  absorbs later points, instead of being clamped away by the first positive score.
- An unattributed staged archive charges the likeliest author, not every flagged process.
- `imagePath` / `commandLine` rule fields fall back to the profile for signal kinds that do
  not carry them (same fix `processName` already had).
- A signature check that threw is retried rather than recorded as untrusted forever.
- Rule-evaluation budget exhaustion is alerted (rate-limited), not just counted.
- `IsRoutableRemote` classifies IPv4-mapped IPv6, CGNAT, 0/8 and multicast as internal.

### Fixed — secrets and files

- **The generated control-plane token was written to every telemetry sink** (incidents.jsonl,
  the audit chain, syslog, webhook, the `/events` buffer). It now goes to
  `%ProgramData%\BruceEDR\control.token` with a SYSTEM + Administrators DACL, and to the
  console only when a person is at it.
- The vault key, audit key, triage packages, and plain-moved quarantine samples are created
  with inheritance disabled (SYSTEM + Administrators) instead of the directory's inherited
  permissions. Plain-moved samples also get a `.quarantined` suffix.
- Deleting the audit `.anchor` sidecar no longer heals a truncation: a missing anchor over a
  populated log is an integrity failure, and no replacement anchor is written until an
  operator runs `audit ack`. The audit key is created first-writer-wins like the vault key.
- API Studio file bodies are confined to `api.studio.fileBodyRoot` (empty = disabled): UNC
  and device paths are refused before the path is touched, and reparse points anywhere
  under the root are refused.
- API Studio pins DNS: after the host allowlist passes, the resolved addresses are checked
  and internal, link-local, loopback and metadata space are refused unless the address itself
  is allowlisted.
- `--install` refuses to register a SYSTEM service from a user-writable location and pins
  `--config` on both the service binPath and the watchdog task.
- A malformed `bruce.config.json` refuses to start instead of silently starting on factory
  defaults; a missing file is still a first run. The watchdog keeps its lenient mode.
- The control plane (`api.control.*`) hot-reloads, so disabling HTTP process actions takes
  effect on reload rather than at the next restart. An IPv6 listen address is bracketed.
- Isolation refuses whole-space and inverted address ranges (`0.0.0.0-255.255.255.255`).
- The webhook sink no longer follows redirects. URL redaction masks a bare token in userinfo.
- Vault entry ids are validated before they name a blob path.
- IOC feeds refuse `/0` prefixes. Watchlist breadth checks refuse `*exe`, bare words as
  path fragments, and two-character command-line fragments; switch-style command-line
  entries match on token boundaries. The GUI confirm names each contain-on-sight entry with
  its match kind.
- The minifilter receives directory prefixes only, not bare artifact names; over-long
  fragments are refused rather than truncated. The memory walker only reads pages whose
  protection actually grants read. Secret scanning recognises `github_pat_`, `sk-`/`sk-proj-`
  and `glpat-` tokens. ETW pump death is retried with backoff; watcher overflow says what was lost.
- Incident ids use the `BR-` prefix. Playbook `requiredTechniques` match sub-techniques.

### Removed

- `allowlist.requireValidChain`. It was never honoured — trust has always required a valid
  chain — so it was removed rather than left as a knob that appeared to do something. Old
  configs that still carry it load unchanged.

## [3.0.0] — 2026-08-26

Renamed to **BruceEDR**, plus operator-authored detections, an offline network map,
and a rebuilt desktop UI.

### Breaking

- **The project is renamed.** Namespaces (`ProcessShield.*` → `BruceEDR.*`), assemblies,
  the solution and project files, and the minifilter (`ShieldFilter` → `BruceFilter`).
- **The config file is now `bruce.config.json`** (was `shield.config.json`). Rename your
  existing file; the schema is unchanged apart from the additions below.
- **Prometheus metrics use the `bruceedr_` prefix** (was `processshield_`). Update any
  dashboards or alert rules that match on the old names.
- **Default service and ETW session names follow the product name**, and per-user state
  moves to `%LOCALAPPDATA%\BruceEDR`.

### Added

- **Watchlist** — name a process, path, SHA-256 or command line and contain it on sight,
  warn, or score it. A `quarantine` entry deliberately outranks a valid Authenticode
  signature; entries resolving to protected Windows processes are reported but never
  contained. Hot-reloaded, with a GUI editor.
- **Network map** — every observed destination plotted by country, hover-linked to the
  endpoint list, with plaintext HTTP called out. Geolocation is fully offline (RIR
  delegation data at /16 resolution); nothing is asked of a third party.
- **Desktop UI rebuilt** — new theme, live telemetry status bar, filterable event feed with
  CSV/JSON export, ATT&CK coverage grouped by tactic, incident reports to the clipboard,
  tray monitoring, and persisted window state.
- `BruceHost.StatsSnapshot()` for structured counters.

### Fixed

Twelve defects found by an adversarial review of the new code, several of them fail-open
in the containment path:

- Watchlist hot reload never reached an already-running process: a per-process identity
  fingerprint short-circuited before the new list was consulted, so adding an entry for
  something you could see running did nothing until a restart.
- Removing or disabling an entry left the conviction latched, because the forced verdict
  was never cleared.
- SHA-256 entries were inert whenever `intel.enabled` was false — the hasher was wired
  behind that flag while the log still reported the entry as armed.
- A `warn` entry silently added its default 50 points and could tip a process into
  containment the operator never asked for. Only `score` entries contribute points now.
- The protected-process guard could not see `System`, `Registry`, `Idle` or
  `MemCompression`, so a containment entry naming them would not have been downgraded.
- `watchlist.alertOnEveryHit` was ignored on reload and missing from the restart-required
  report; it now rides on the compiled list and reloads with it.
- The Settings and Watchlist editors each wrote a whole stale config snapshot, silently
  reverting each other's saves.
- Saving the watchlist dropped the ATT&CK techniques of every entry.
- `IsPrivate` missed IPv6 unique-local (`fc00::/7`) and IPv4-mapped private space, which
  would have plotted internal hosts on a world map.
- The endpoint header counted every endpoint while the map and table showed only the
  first 300; the cap is now reported rather than silent.
- Row hover was dead in four list views (an inline `Background` outranks a style trigger).
- The release package shipped the map feature without its data.

## [2.0.0] — 2026-08-11

The framework release. v1 was a behavioural agent with hardcoded detections; v2 turns it
into something you can extend, integrate and regression-test without touching C#.

Source grew from roughly 5,000 to roughly 28,500 lines, alongside 15,000 lines of tests.

### Added

**Detection content is now data, not code**
- JSON detection rule engine, Sigma-inspired: 14 operators, 25 matchable fields, AND/OR/NOT
  clauses, compiled regexes with a 250 ms match timeout, and per-rule ATT&CK technique ids.
- 72 shipped rules across 5 packs covering LOLBin abuse, credential access, persistence,
  command-and-control and exfiltration. Hot-reloadable — edit the JSON, type `reload`.
- Negative scores act as allowlist rules, so tuning suppresses noise without hiding evidence.
- Rule authoring guide at `rules/detection/README.md`.
- MITRE ATT&CK catalogue; every alert now carries technique ids, and coverage is visible from
  the console (`attack`) and a new GUI tab.

**Offline detection testing**
- `--selftest` validates every rule pack and replays every scenario through a real engine on a
  simulated clock. No admin, no malware, runs in under a second.
- JSON-Lines trace format plus three shipped scenarios, one of which is a benign
  developer-workstation trace that exists purely as a false-positive regression guard.
- `tools/verify.ps1` — build, tests, rule validation and replay in one command.

**New telemetry sources**
- Separate user-mode ETW sessions for DNS queries, AMSI script content, registry writes and
  cross-process handle access. Each degrades independently rather than taking the agent down.

**Behavioural analytics**
- C2 beacon detection using median inter-arrival time and median absolute deviation, so
  jittered beacons are still caught.
- DGA and DNS-tunnelling scoring.
- Process lineage tracking, hardened against PID reuse and hostile parent cycles.
- Score decay, so a long-lived process cannot trip a threshold on accumulated noise.

**Response**
- AES-256-GCM encrypted quarantine vault with a manifest, integrity verification and restore.
  A quarantined payload is no longer a runnable file sitting in a folder.
- Config-driven response playbooks.
- Host network isolation with an allowlist, and forensic triage package collection.

**Integration**
- Elastic Common Schema, OCSF 1.1 and CEF output formats, so an existing SIEM ingests
  BruceEDR without a custom parser.
- Prometheus metrics.
- Localhost-only REST control plane with bearer auth — disabled by default, read-only by
  default, and refuses to bind to a non-loopback address.

**Analysis and intel**
- Dependency-free PE reader: sections, entropy, imphash, packer indicators, suspicious imports.
  Bounds-checked at every offset, because it gets pointed at hostile files.
- Indicator feeds: SHA-256/MD5/domain/IPv4/IPv6/CIDR/URL, matched via hash sets.
- Secret scanner with entropy gating.

**API Studio**
- Imports Postman v2.1, OpenAPI 3, Swagger 2, HAR and curl.
- Sends requests, evaluates assertions, and chains captured values between requests.
- Passively grades responses for TLS, security headers, CORS, cookie flags, leaked secrets and
  PII, mapped to the OWASP API Security Top 10.
- Exports to Postman, OpenAPI, `.http`, curl and Markdown; reports to JSON, JUnit, HTML.
- Builds a collection directly from the endpoints the agent *observed* processes contacting.
- Locked down by default: no host is reachable until allowlisted, state-changing verbs and
  plain HTTP are refused, requests are rate-limited and responses size-capped.

### Changed

- Containment now publishes incident updates. Previously every piece of evidence observed
  *after* a process was contained was discarded, so an incident could be recorded as "encoded
  PowerShell" when it was actually credential theft followed by staging and exfiltration.
  New ATT&CK techniques on a contained process now raise a bounded, log-only update.
- `amsi-bypass-attempt` and `lsass-handle-with-vm-read` scored high enough to quarantine
  unaided. Both document false positives including Microsoft Defender, Windows Error Reporting
  and Task Manager — at that score a default install would suspend the user's antivirus. Both
  lowered so they require corroboration; a test pins the only two rules still permitted to
  quarantine on their own.
- Telemetry sinks accept a format, so JSONL, syslog and webhook can emit ECS/OCSF/CEF. The
  audit chain deliberately keeps the native shape, because its HMACs are computed over it.
- Quarantine moves files into the encrypted vault when enabled, falling back to the previous
  plain move otherwise.

### Fixed

- **The published repository contained `audit.log.key`** — the per-install secret that keys the
  tamper-evident audit chain. Anyone with it can re-forge that install's audit log, defeating
  the one guarantee the log exists to provide. Removed and untracked.
- **`tests/Tests.cs` on `main` did not compile.** It constructed `DetectionEngine` with a
  memory scanner as the second argument, but that parameter was removed when scanning moved to
  `BruceHost`. `dotnet test` failed on a clean clone.
- `obj/` build artifacts were committed; now untracked.
- Prometheus `# HELP` text double-escaped backslashes in gauge names.

### Security notes

The encrypted vault carries the same honest caveat as the audit log: the key sits beside the
data, so it defeats accident and opportunism, not an attacker who already holds your privilege
level. Host isolation with an empty allowlist will cut off your own remote session — the
console makes you confirm, a playbook does not.

Unchanged from v1: PPL/ELAM tamper protection and production driver signing remain gated behind
Microsoft vendor programs, and the minifilter is test-signed for lab use only.

### Verified at release

Zero build warnings, 1,969 tests passing, 72 rules loading with no validation errors, and 3 of 3
replay scenarios meeting their expectations. The extended ETW monitors have not been soak-tested
against a live fleet, and neither the GUI nor the live agent was smoke-tested in the build
environment, since both require Administrator rights.

## [1.0.0]

Initial release: ETW/WMI monitoring, exfil-chain scoring, Authenticode trust, suspend-first
containment, hash-chained audit log, Windows Service with watchdog, WPF GUI, kernel minifilter.
