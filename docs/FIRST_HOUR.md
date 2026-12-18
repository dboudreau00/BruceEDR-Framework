# Your first hour

A guided tour for someone who has never used an EDR. You will replay four recorded attacks and, at
each stop, ask the same four questions a SOC analyst asks:

1. **What is the attacker doing?**
2. **Which signal fires, and why is that suspicious?**
3. **What would I check next?**
4. **What does a harmless program that triggers the same signal look like?** (A false positive.)

Everything here is a replay. The engine is real, the recordings are made up, no monitor runs and
nothing on your machine is touched, so it is safe on any Windows PC. The process ids in a replay are
fiction: a pid names a process only while it runs, and Windows gives the number to a later program
soon after, which is why a real log always needs a time beside a pid. Words you do not know are in
[GLOSSARY.md](GLOSSARY.md); how the engine adds things up is in [ARCHITECTURE.md](ARCHITECTURE.md).

**Before you start.** Install BruceEDR (see the README), open it, and stay on the set-up screen.
Leave the response mode on **Monitor only**. On the right is **Replay a recorded attack**: pick a
scenario and press **Replay selected scenario** (or double-click it). The app jumps to the
Dashboard and plays the trace in about twenty seconds. The banner at the top says what the scenario
is and what to look at. **End replay** takes you back.

Replay needs nothing from the PC. When you later move on to monitoring this machine for real, run
`BruceEDR.exe --doctor` first: it checks the PC without starting or changing anything and prints a
fix beside everything it finds. Three more commands look at one thing each, and none of them starts
monitoring either: `BruceEDR.exe --security-products` lists the antivirus BruceEDR sees beside it,
`BruceEDR.exe --scan <file>` asks that antivirus about one file, and `BruceEDR.exe --test-outputs`
sends one marked test event to your SIEM, if you have set one up. [INTEGRATIONS.md](INTEGRATIONS.md)
is the map of everything BruceEDR plugs into.

## Stop 1: the infostealer chain (15 minutes)

**The attacker.** A Word document, opened from an email, runs a macro. The macro starts PowerShell
hidden and with an encoded command. PowerShell copies the browser's saved logins and the key that
unlocks them (Chrome's Login Data and Local State, Firefox's logins.json and key4.db), packs them
into a zip in the Temp folder, writes a Run key so it returns after a restart, looks up a name at a
dynamic-DNS provider, and connects out about a second and a half after the zip was made.

**Do this.** On the Dashboard, wait for **powershell.exe** to appear under **Process verdicts**,
and select it. Read the detail panel from the top: **LINEAGE** (who started it), **COMMAND LINE**,
the **MITRE ATT&CK** chips (hover for the name), and **WHY IT FLAGGED**. Click a few reasons. Each
one opens to the rule's own explanation: why the behaviour is suspicious, and what a false
positive looks like.

Now ask the questions, signal by signal:

| What the attacker does | Why it is suspicious | What you would check next | What a false positive looks like |
| --- | --- | --- | --- |
| Word starts PowerShell | An office program has no everyday reason to start a shell. A macro does it to run its payload. | Open the document and find who sent it; read the whole chain in LINEAGE. | A macro your own finance team wrote that calls a script to build a report. |
| `-nop -w hidden -enc ...` | Hidden window, no profile, and a command encoded so that a quick read shows nothing. | Decode the base64 (it is UTF-16 text) before you judge it. | Management and install tools send encoded commands on purpose; `-NoProfile` alone is what most admins type. |
| Reads Login Data, Local State, logins.json, key4.db | Only the browser that owns them should read them, and the key file is useless without the database, so a stealer takes both. | Which program is it, who signed it, who started it? | A backup tool, a browser-profile migration tool or a password-manager importer reads the same files. |
| A zip in Temp seconds after | Stolen files are gathered into one archive so they leave in one connection. | What is inside it, who made it, what happened next? | A developer zipping a release folder; an installer unpacking a cabinet. |
| A Run key written by PowerShell | Persistence: the attack survives a restart. | What file does the value start, and where does it live? | Installers and updaters write Run keys constantly. It is the writer (a script host) that is odd. |
| A dynamic-DNS name | A free name the attacker can repoint at a new server whenever the old one is blocked. | Who owns the name, and has this computer looked it up before? | A home lab or developer tunnel using one of these services. |
| A connection right after the zip | The last step of collect, stage, exfiltrate: the moment the data can leave. | Destination owner and age, how much was sent, did it follow the archive within seconds? | A person uploading a file they just zipped, or a cloud backup. |

Two things to notice, because they teach more than the table:

- **Is every observation counted once?** A built-in check compiled into the engine and a JSON rule can
  both describe the same thing (here: an Office program starting PowerShell). The engine scores that
  once and shows the rule's row, because the rule quotes the evidence; the origin line when you open a
  reason says which kind it is. Run `BruceEDR.exe --selftest --verbose` and read the list yourself: it
  prints every reason with its points and the rule behind it, for every scenario, so you can check
  that no two rows are the same behaviour.
- **Order matters more than count.** The upload comes seconds after the zip, and the zip comes after
  the credential reads. Any one of them alone is a normal Tuesday.

**Then explain it.** Open **Incident triage** (`Ctrl+1`), pick the detection, and press **Play scene**.
Choose the **Teacher** reader, and press **Use built-in explainer** if you have not added a model key.
Read each step, then switch to **SOC analyst** and compare. Each step lists its own reasons with
their points, and the step where the running score reaches the contain score is marked: that is
where the engine decided. The built-in explainer is a set of text templates, not a model: it can be
wrong, and the reasons list is the record.

## Stop 2: the melted dropper (10 minutes)

**The attacker.** A script on a mounted disk image drops `kb5004.exe` in Temp and runs it. That
program calls out, drops and starts a second program (`syshelper.exe`) that persists itself, reads
the browser's saved logins, stages a zip, renames six documents to end in `.locked`, and uploads.
The first program is then deleted by a `cmd.exe` it started, a third program deletes itself when
it exits, and an ordinary installer is deleted after it ran.

**Do this.** Open the **File map** (`Ctrl+3`). Files that deleted themselves (the program **melted**)
are orange and drip. Click one for its story: who made it, who ran it, who deleted it. Then the
**Process map** (`Ctrl+2`): lit nodes are the ones the engine scored.

**The lesson is what is not lit.** Only `syshelper.exe` is scored. The script host, the dropper,
the `cmd.exe` that removes it and the self-deleting updater add nothing, because no rule describes
them. The six renamed documents add nothing either: the built-in mass-rename check starts at ten of
the user's documents in a minute. A detection list is a list of what somebody thought of, and every
threshold is a line someone drew. Ask: what would I have to see to catch each of these, and would a
monitor report it? (The renames are the interesting case: [FIRST_RULE.md](FIRST_RULE.md) comes back
to them.)

**A false positive for this stop.** Installers that delete themselves after a reboot, and updaters
that replace their own file, melt too. A melt on its own proves nothing; a melt after a program
reached the network and read other programs' stores does.

## Stop 3: the RAT and its beacon (10 minutes)

**The attacker.** A program in the user's AppData folder named like a OneDrive updater loads a
remote-access module, writes a Run key, resolves a dynamic-DNS name and then calls the same address
twelve times, about thirty seconds apart, with a little random delay.

**Do this.** Open **API surface** (`Ctrl+7`) and find the address marked **beacon**. Then read the
reason that describes it on the Dashboard: it gives the median gap and how much the gaps vary. The
detector measures the *spread* of the gaps, not whether they are equal, because attackers add
jitter. Switch on **Only beaconing** to see how few addresses qualify.

| Signal | Why it is suspicious | What you would check next | False positive |
| --- | --- | --- | --- |
| A remote-control module name loaded | The names of well-known remote-access tools are the strongest, and easiest to change, clue. | Which file loaded it, from where? | A genuine VNC server or remote-support product. |
| A steady rhythm to one address | Software that checks in for orders behaves like this. | Path (AppData, not Program Files), signer, a Microsoft-sounding name on a program that is not Microsoft's, owner of the destination. | An update checker, a mail client or a telemetry agent polls on a schedule too. The rhythm is a lead; the path and the owner decide. |

The named pipe in this trace appears only in replay: no live monitor reports pipes yet.

## Stop 4: a developer's morning, and why nothing is the answer (5 minutes)

**What happens.** A developer pulls from a repository, restores packages, builds with msbuild, runs
a Node build and produces two release archives, connecting to a few servers on the way.

**Do this.** Replay **Benign developer day**. The Dashboard says *Nothing flagged*, and that is the
result. msbuild and PowerShell are both tools attackers borrow, archives are created, and outbound
connections are made. What is missing is the combination: an unusual parent, a credential store, an
archive in a staging folder, a connection right after it. A detection that fires here would stop
builds, and outages are how detections get switched off.

Open **Insights** (`Ctrl+6`) to see what ordinary activity looks like as charts, then compare it with
the chain you saw first.

## Stop 5: what the numbers do not mean (5 minutes)

Open **Coverage** (`Ctrl+0`). A coloured cell means **at least one rule cites that technique**. It
does not mean the technique is detected, or that the rule works against a real attack, and the table
lists only the techniques this project catalogues, a part of ATT&CK. Hover a cell, follow a technique
to MITRE's page, and ask what an attacker could do in the grey cells.

## How what you just did maps to a SOC

| A SOC does | In BruceEDR | Honest gap |
| --- | --- | --- |
| **Alert** | Live events, the Dashboard, the tray notice, syslog or webhook in four formats. | No priority beyond the score. |
| **Triage** (decide what the alert is) | The score, WHY IT FLAGGED, Incident triage and its readers. | The explainer is templates, or a model that can be wrong. |
| **Investigate** | Process map, File map, lineage, API surface, Network map, Insights. | The strongest part. A forensic package (`triage N`) is console only. |
| **Contain** | Suspend, Release, End process, Allow; the enforce playbook; the files containment moved to the vault, listed for the process with **Restore files**. | Host isolation is console only. With no engine running, `BruceEDR.exe --vault list` and `--vault restore <id>`. Actions are off during a replay. |
| **Document** | Copy report (plain text), the incident library, CSV and JSON export, **Mark reviewed (false positive)**. | No true-positive disposition, no analyst notes, no status. |
| **Tune** | Allow, **Stop this rule for this program** (one rule, one program), the warn and contain scores, profiles. | Deciding whether a false positive needs an exception, an allow or a better rule is still you. |

## What to do next

Read the code path in [ARCHITECTURE.md](ARCHITECTURE.md), then [write your first rule](FIRST_RULE.md),
which closes one of the gaps you found at Stop 2, and keep the glossary open in another window. When you replay something and the result surprises you,
that is the project working as intended: open an issue with the scenario.
