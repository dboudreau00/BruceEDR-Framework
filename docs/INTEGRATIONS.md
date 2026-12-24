# Integrations: everything BruceEDR plugs into

BruceEDR is built to sit beside the tools you already have, not in place of them. This page is the
map: every point where BruceEDR meets another product or your own content, what it is, when to use
it, and where the full page is. The second half, "Add your own", shows how a third-party product
plugs in, with complete examples.

Start here on a new install:

```
BruceEDR.exe --doctor
```

It is read-only, and it has a section for most of what is on this page: the antivirus Windows
reports, the security vendor list, Microsoft Defender's event log, the antivirus bridge (`BruceEDR.AvBridge.exe --doctor`
checks each file scanner), the outputs
and the webhook's secret, the control API, and Scout. Every warning comes with its fix.

## What was tested, plainly

Read this before you rely on any of it.

- **Antivirus:** only Microsoft Defender Antivirus on Windows 11 was exercised on a live machine.
  Other products are handled by the same code (Windows Security Center, AMSI, the vendor list) and
  were not each run live. The table in [AV_COEXISTENCE.md](AV_COEXISTENCE.md) says product by
  product what was checked.
- **SIEM:** the sending side is covered by the test suite against listeners on the same machine.
  The receiving side was not: the Splunk, Elastic, Microsoft Sentinel and Wazuh recipes and content
  were **written from each product's documentation and not run against a live instance**.
- **Sample lookup and submission:** the test suite never calls VirusTotal or UnpacMe; it uses a
  fake transport. The VirusTotal requests were written from VirusTotal's API v3 reference, and
  UnpacMe is not reached at all in this version. [SAMPLE_SUBMISSION.md](SAMPLE_SUBMISSION.md) says
  what was checked against a live service.
- **The examples on this page** are loaded by the test suite through the same loaders the agent
  uses, so they are valid configuration. That proves the example is well formed. It does not prove
  that the third-party product on the other end behaves as its documentation says.

## The map

| Integration point | On a fresh install | Full page |
| --- | --- | --- |
| Antivirus coexistence | on, read only | [AV_COEXISTENCE.md](AV_COEXISTENCE.md) |
| Microsoft Defender detections | on, read only, through the AvBridge companion the installer selects | [AV_COEXISTENCE.md](AV_COEXISTENCE.md) |
| Antivirus second opinion (file scanning) | on for AMSI and Defender, through the AvBridge companion; no external scanner | [AV_SCANNING.md](AV_SCANNING.md) |
| Sample lookup and submission (VirusTotal, UnpacMe) | off; sends nothing | [SAMPLE_SUBMISSION.md](SAMPLE_SUBMISSION.md) |
| SIEM outputs (file, syslog, webhook) | the incident file only; syslog and webhook need the Forwarder companion | [SIEM.md](SIEM.md) |
| SIEM content (parsers, templates, rules) | shipped, nothing to switch on | [integrations/siem](../integrations/siem/README.md) |
| Control API | off | [CONTROL_API.md](CONTROL_API.md) |
| Playbooks | built-in ladder; acts in enforce mode only | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Watchlist | on, with no active entry | [README](../README.md) |
| Scout and RunCommand | off | [SCOUT.md](SCOUT.md) |
| Rule packs | shipped and loaded | [rules/detection](../rules/detection/README.md), [FIRST_RULE.md](FIRST_RULE.md) |
| Safe-process lists and the security vendor list | shipped and loaded | [safe-processes](../safe-processes/README.md), [AV_COEXISTENCE.md](AV_COEXISTENCE.md) |
| Intel feeds | on, with no feed | [intel/feeds](../intel/feeds/README.md) |
| YARA | not in the release build | [GETTING_STARTED.md](../GETTING_STARTED.md) |
| Replay scenarios | shipped; run by `--selftest` | [Replay/scenarios](../Replay/scenarios/README.md) |

### Antivirus coexistence

**What it is.** BruceEDR asks Windows which antivirus products are installed and in what state
(`BruceEDR.exe --security-products`), and a list of security vendors keeps containment off their
signed, installed programs. BruceEDR never adds an exclusion to another product, never turns a
protection off, and never suspends, blocks or quarantines one.
**When to use it.** Always: it is on by default and only reads. Open the page when you run a
third-party antivirus or a second EDR, or when you want to know which exclusions you may add
yourself. [AV_COEXISTENCE.md](AV_COEXISTENCE.md)

### Microsoft Defender detections

**What it is.** While BruceEDR monitors, the **AvBridge** companion (selected by the installer) reads
Defender's own detections from the `Microsoft-Windows-Windows Defender/Operational` event log, sends each one to
every output, and adds
points (`integrations.defenderEvents.score`, 40) to a process the detection names.
**When to use it.** When you want Defender's verdicts and BruceEDR's behaviour in one stream in
your SIEM. It is quiet on a PC without that log. Detections of a third-party antivirus are not
read; forward that product's own log. [AV_COEXISTENCE.md](AV_COEXISTENCE.md)

### Antivirus second opinion

**What it is.** When a process reaches a verdict, BruceEDR asks the installed antivirus about the
program's file: through AMSI (whichever product registered a provider), through Microsoft
Defender's command line tool, or through a command line scanner you configure. The answer is
written on the incident; a detection adds points and a clean scan removes none. The same scanners
answer `BruceEDR.exe --scan <file>` and the playbook action `ScanWithAntivirus`.
**When to use it.** Leave it on. Add a scanner when you have an on-demand scanner (ClamAV, a
vendor's command line tool) whose opinion you want on every incident. Nothing leaves the machine.
[AV_SCANNING.md](AV_SCANNING.md)

### Sample lookup and submission

**What it is.** BruceEDR can look a program's SHA-256 up at VirusTotal (only the hash leaves the
PC) and, when you allow it, upload one file you pick and confirm. A detection above your threshold
adds points; a clean or unknown answer removes none. UnpacMe is documented and configured but not
reached in this version. Off by default; the API key lives in a protected file
(`BruceEDR.exe --set-virustotal-key`), never in the config.
**When to use it.** On a lab or analysis PC, to get many engines' opinion on a program BruceEDR
flagged. Never upload documents or anything with personal or company data: an upload is shared and
cannot be taken back. [SAMPLE_SUBMISSION.md](SAMPLE_SUBMISSION.md)

### SIEM outputs

**What it is.** Every event is written to `incidents.jsonl` (rolled over at `telemetry.maxFileMegabytes`, 64 MB by
default, keeping `telemetry.keepFiles` older files; readable by SYSTEM and administrators only), and can also be sent by syslog (UDP, TCP or TLS) or to an
HTTPS webhook, through the **Forwarder** companion (add it with the installer's Modify), in one of four formats: BruceEDR's own JSON, Elastic Common
Schema, OCSF or CEF. `BruceEDR.exe --test-outputs` sends one marked test event through every output
that is on and says what came back.
**When to use it.** As soon as more than one person, or more than one machine, is involved: the
copy in the SIEM is the one an attacker on the PC cannot edit. [SIEM.md](SIEM.md)

### SIEM content

**What it is.** Ready-made files for the receiving side: Splunk props, transforms and searches, an
Elastic index template and ingest pipeline, Microsoft Sentinel parsers and analytics rule samples,
Wazuh rules and a decoder, a note for rsyslog, syslog-ng and Graylog, and sample events in every
format. Tests check every field name in them against what the agent emits.
**When to use it.** When you set up one of those products. They were written from product
documentation and not run against a live instance, so treat your first real event as the
acceptance test. [integrations/siem](../integrations/siem/README.md)

### Control API

**What it is.** A small HTTP API on the PC itself (loopback only, bearer token): status, recent
events, tracked processes, rules, ATT&CK coverage, observed endpoints, Prometheus metrics, and,
only when `allowActions` is on, suspend, resume and end a process.
**When to use it.** For a dashboard, a health check, a Prometheus scrape or a SOAR step that runs
on the same PC. It cannot change configuration, rules or Scout, and it cannot be reached from
another machine. [CONTROL_API.md](CONTROL_API.md)

### Playbooks

**What it is.** An ordered list of rules that turns a verdict into actions (Log, Suspend,
FirewallBlock, QuarantineFiles, CollectTriage, NotifyWebhook, ScanWithAntivirus, Kill,
IsolateHost). A built-in ladder is used until `response.playbookPath` names your own file.
**When to use it.** When the built-in response is not what you want, for example to scan before
anything else or to only log for a group of machines. A playbook acts in enforce mode only; in
monitor mode the log says what it would have done. [ARCHITECTURE.md](ARCHITECTURE.md)

### Watchlist

**What it is.** Your own detections without writing a rule: name a program, path, SHA-256 or
command line fragment and have it contained on sight (in enforce mode; in monitor mode, the default, it is only reported as
*would contain*), warned about, scored, or allowed. Saved
entries are live in about a second.
**When to use it.** When you know the identity of what you are hunting (an indicator from an
incident report, a tool that has no business on your machines), or to stop scoring a program you
trust. The "Or just name the thing" section of the [README](../README.md) has the format.

### Scout and RunCommand

**What it is.** Exact-name tripwires with their own switch: when a program you name starts, Scout
runs an ordered schedule of steps. One step, `RunCommand`, starts a program or script of yours with
the agent's rights, which is how another tool can be driven from a tripwire.
**When to use it.** For the few program names that are never legitimate on your machines. Scout is
off by default and starts as a dry run. `RunCommand` is off behind three switches and a typed
acknowledgement, because it runs as SYSTEM under the service: read its warning first.
[SCOUT.md](SCOUT.md)

### Rule packs

**What it is.** Detection rules are JSON files in `rules/detection/`, each with ATT&CK technique
ids, loaded at start and on `reload`. No C# and no rebuild.
**When to use it.** To detect a behaviour the shipped packs do not, or to quiet one that is normal
for you (a rule with a negative score). Put your rules in a file of your own, because an upgrade
replaces the shipped packs. [rules/detection](../rules/detection/README.md) has the schema and
[FIRST_RULE.md](FIRST_RULE.md) writes one with you.

### Safe-process lists and the security vendor list

**What it is.** Two lists of programs containment leaves alone while detection still scores them:
`safe-processes/*.json` by full path (Windows helpers, VM guest tools, your backup agent), and
`integrations/security-vendors.json` by Authenticode publisher (antivirus and EDR products).
**When to use it.** Before you switch to enforce mode on a machine that runs management or
security software the shipped lists do not name. Both lists are refused when a standard user could
edit them. [safe-processes](../safe-processes/README.md), [AV_COEXISTENCE.md](AV_COEXISTENCE.md)

### Intel feeds

**What it is.** Plain text files of indicators (file hashes, domains, IP addresses, CIDR ranges,
URL fragments) dropped into `intel/feeds/`. A match adds `intel.hitScore` points to the process. URL fragments are
looked for in command lines and scripts, not in network traffic.
**When to use it.** When you have indicators from a threat intelligence platform, an ISAC or an
incident, and can export them one per line. BruceEDR ships no feed of its own and downloads none.
[intel/feeds](../intel/feeds/README.md)

### YARA

**What it is.** An optional memory scan engine. The release build scans with a built-in string
scanner; a source build with `-p:EnableYara=true` can use YARA rules from `detection.yaraRulesPath`
when `detection.memoryScanEngine` is `yara`.
**When to use it.** When you build from source and already maintain YARA rules. If the engine
cannot load, the agent says so and falls back to the built-in scanner.
[GETTING_STARTED.md](../GETTING_STARTED.md), section 7.

### Replay scenarios

**What it is.** A recorded or hand-written sequence of signals, one JSON object per line, replayed
through the real detection engine on a simulated clock. Nothing on the machine is touched.
**When to use it.** To prove a rule fires (and that it does not fire on ordinary work) before it
ships, and to hand someone a detection they can reproduce in milliseconds.
`BruceEDR.exe --selftest` replays every scenario. [Replay/scenarios](../Replay/scenarios/README.md)

## Add your own

Four places where a product BruceEDR has never heard of plugs in. Each example is complete, and each
is loaded by the project's tests through the loader the agent uses.

### 1. Your scanner: an entry under `integrations.scan.scanners`

Any on-demand scanner that takes a file on its command line and answers with an exit code. This one
is ClamAV's `clamdscan.exe`, which asks the running ClamAV service and so answers quickly:

```json
"integrations": {
  "scan": {
    "secondOpinion": "onVerdict",
    "scanners": [
      {
        "name": "ClamAV",
        "path": "C:\\Program Files\\ClamAV\\clamdscan.exe",
        "arguments": [ "--no-summary", "{file}" ],
        "detectedExitCodes": [ 1 ],
        "cleanExitCodes": [ 0 ],
        "timeoutSeconds": 60,
        "enabled": true
      }
    ]
  }
}
```

What your scanner has to do:

- Take the file's full path as an argument (`{file}` is replaced by it) and only read the file.
- Exit with a code you can list: at least one under `detectedExitCodes` and one under
  `cleanExitCodes`. Any other code is reported as an error, never as clean.
- Be an `.exe` at a full path that only administrators can change (`C:\Program Files\...`). It is
  started directly, never through a shell, and BruceEDR refuses a program a standard user could
  replace, because under the service it runs as SYSTEM.

Check it: `BruceEDR.AvBridge.exe --doctor` lists the scanner as usable or says why not, and
`BruceEDR.exe --scan <file>` prints its answer for one file. The exit codes above are the ones
ClamAV documents; this entry was not run against a live ClamAV install.
Everything else: [AV_SCANNING.md](AV_SCANNING.md).

### 2. Your security product: an entry on the vendor list

So that enforce mode never suspends or blocks your antivirus, EDR or backup agent's signed
programs. Create `integrations/security-vendors.local.json` beside the shipped list (an upgrade
replaces the shipped file and leaves yours alone):

```json
{
  "description": "Security products on our machines that the shipped list does not name.",
  "vendors": [
    { "publisher": "Example Security Ltd", "product": "Example Endpoint", "note": "our second EDR" },
    {
      "publisher": "Big Vendor Corporation",
      "product": "Big Vendor Antivirus",
      "folders": [ "%ProgramFiles%\\Big Vendor\\Antivirus" ],
      "note": "this vendor signs many other programs, so only its antivirus folder counts"
    }
  ]
}
```

What your product has to do:

- Sign its programs with Authenticode. `publisher` is the exact name the signature carries (the
  part after `CN=`), no wildcards.
- Install where only administrators can write. A copy of a signed program in a user's folder is
  contained like any other program.

The process is still scored and its verdicts are still recorded; only the response is withheld.
Check it: `BruceEDR.exe --security-products` and `BruceEDR.exe --doctor` both print how many
publishers loaded and name any file or entry that was refused. A product whose helper is unsigned
goes on a [safe-process list](../safe-processes/README.md) by full path instead. That entry counts only for a program Windows
runs under a service account; one that runs as the signed-in user needs a signature and the vendor list, or monitor mode.
Everything else, the trade-off included: [AV_COEXISTENCE.md](AV_COEXISTENCE.md).

### 3. Your receiver: a webhook

For a SOAR platform, a ticketing system, a chat bridge or a collector of your own. BruceEDR POSTs
each event to one HTTPS address:

```json
"telemetry": {
  "format": "native",
  "webhook": {
    "enabled": true,
    "url": "https://soar.example.net/hooks/bruceedr",
    "headers": [ { "name": "X-Source", "value": "bruceedr" } ],
    "secretHeader": "Authorization",
    "secretPrefix": "Bearer ",
    "secretFile": "C:\\ProgramData\\BruceEDR\\webhook.secret"
  }
}
```

Store the token with `BruceEDR.exe --set-webhook-secret` from an administrator prompt. It never
goes in the config file, which every user of the PC can read.

What your receiver has to do:

- Accept one `POST` per event. With `format` `native`, `ecs` or `ocsf` the body is one JSON object;
  with `cef` it is one line of text. With `"envelope": "splunk-hec"` the event is wrapped the way
  Splunk's HTTP Event Collector expects.
- Answer with any `2xx` status. Anything else, and no answer within 10 seconds, counts as a failed
  send and is reported by the agent. Redirects are not followed.
- Present a certificate the PC trusts. There is no switch to skip that check.
- Not rely on delivery being guaranteed. An event that did not reach the receiver at all (no connection, no answer in time, a name that does not resolve) stays first in
  line and is tried again, after 1 second and then with a growing wait of up to a minute; the events after it wait behind it. Up to
  4,096 events wait in memory; when they are full, the oldest are dropped and counted, and the output is reported as failing. An
  answer that is not a success, such as HTTP 400 or 503, is final: that event is counted as lost and the next one is sent. When the
  Forwarder stops, it spends at most 3 seconds an output on what still waits, and says in one `WARN` event how many events were
  left. After a timeout an event can arrive twice. If you cannot lose events, read `incidents.jsonl`
  with your own agent instead (it has to run as SYSTEM or as an administrator to read the file).

One event in the `native` format, exactly as it arrives (this is a line of
[the samples](../integrations/siem/samples/native.jsonl)):

```jsonl
{"Level":"ACTION","Category":"response","TimeUtc":"2026-03-09T14:30:09.902Z","Pid":6184,"Process":"powershell.exe","Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","Score":95,"Trigger":"Process contained","Reasons":[],"StagedArchives":[],"Message":"pid 6184 powershell.exe: frozen (suspended); 1 staged archive(s) moved to the vault; awaiting an analyst (Release or End in the desktop app, resume or kill in the console)","IncidentId":"BR-20260309-00001-6184","Techniques":[],"RuleIds":[],"ParentPid":0,"CommandLine":"","User":"","Ancestry":[],"RemoteEndpoints":[],"Domains":[],"Sha256":""}
```

`Level` is `INFO`, `WARN`, `QUARANTINE` (a contain verdict), `ACTION` or `ERROR`. `IncidentId` ties
together every event about one process.

When BruceEDR stops with work it had not finished or confirmed, it writes one `WARN` line for each
piece, with `Trigger` `unconfirmed at shutdown` and what it knew in `Pid`, `Process`, `IncidentId`,
`Reasons` and `Message`: containment still waiting for its turn or cut off while it ran, an action an
analyst or Scout asked for that had not started, a detection that came in too late to be scored, and
events the Forwarder or the antivirus bridge had not been handed yet. The next start writes one for
each process whose release (resume) a crashed run began and never finished. The last line of a run,
`shutdown complete.`, counts them (`unconfirmed=`) and the signals that were never looked at
(`signalsNotScored=`). The lines of a stop are written after the link to the companions has closed,
so they are in `incidents.jsonl` and the audit log but are not sent to a SIEM. Nothing else about the
format changed: a reader that does not know this trigger reads them as any other `WARN`.

Check it: `BruceEDR.exe --test-outputs` sends one marked
test event and prints the status your receiver answered with.
Everything else, the secret's rules included: [SIEM.md](SIEM.md).

### 4. Your automation: a control API client

For a script, a dashboard or a monitoring system on the same PC. Switch the API on, read only:

```json
"api": {
  "control": {
    "enabled": true,
    "address": "127.0.0.1",
    "port": 8787,
    "token": "",
    "allowActions": false
  }
}
```

With `token` empty the agent makes a new random token at every start and writes it to
`C:\ProgramData\BruceEDR\control.token`, which only SYSTEM and administrators can read. A complete
client, run from an administrator PowerShell on the PC:

```powershell
$api     = "http://127.0.0.1:8787"
$token   = (Get-Content "C:\ProgramData\BruceEDR\control.token").Trim()
$headers = @{ Authorization = "Bearer $token" }

# Is the agent up, and which release is it? This route needs no token.
$health = Invoke-RestMethod "$api/health"
"BruceEDR $($health.version) answered: $($health.status)"

# Is it really monitoring? A 200 alone does not say so.
$status = Invoke-RestMethod "$api/api/v1/status" -Headers $headers
if (-not $status.engineAlive -or -not $status.engineAnswering -or $status.notMonitoring) {
    Write-Warning "Not monitoring: $($status.notMonitoring)"
}
foreach ($problem in @($status.monitorProblems) + @($status.sinkProblems)) {
    Write-Warning $problem
}

# Which programs reached the contain score, was anything done to them, and what happened most recently?
"Mode: $($status.mode)"      # monitor reports only; enforce contains
Invoke-RestMethod "$api/api/v1/profiles?contained=true" -Headers $headers |
    Select-Object Pid, Generation, ProcessName, Score, Containment, IncidentId
Invoke-RestMethod "$api/api/v1/events?limit=20" -Headers $headers |
    Select-Object TimeUtc, Level, Process, Pid, Score, Trigger
```

What your client has to do:

- Run on the same PC, or reach it through a tunnel you authenticate yourself. The API listens on
  loopback only and has no TLS.
- Send `Authorization: Bearer <token>` on every route except `/health`, and read the token again
  after the agent restarts.
- Treat `engineAlive`, `engineAnswering`, `notMonitoring`, `monitorProblems`, `coverageGaps` and `sinkProblems` as
  the health signal, not the HTTP status.
- For Prometheus: scrape `/api/v1/metrics` with the token. It answers in the Prometheus text
  format with the matching content type.

To act on a process the client also needs `allowActions` set to `true`, and should pass the
`generation` it read from `/api/v1/profiles` so that a reused process id is refused.
Everything else, and what the API can never do: [CONTROL_API.md](CONTROL_API.md).

### Other places your content goes

| You have | Put it | Page |
| --- | --- | --- |
| A detection for a behaviour | a JSON rule in a pack file of your own under `rules/detection/` | [FIRST_RULE.md](FIRST_RULE.md) |
| A name, path, hash or command line to act on | a watchlist entry | [README](../README.md) |
| Indicators from a threat intelligence source | a text file in `intel/feeds/` | [intel/feeds](../intel/feeds/README.md) |
| A program that must run when a named tool starts | a Scout `RunCommand` step | [SCOUT.md](SCOUT.md) |
| A management or backup agent that enforce mode must not touch | a safe-process list entry | [safe-processes](../safe-processes/README.md) |
| A different response to a verdict | a playbook file | [ARCHITECTURE.md](ARCHITECTURE.md) |
| A recorded attack, or a false positive you hit | a replay scenario | [Replay/scenarios](../Replay/scenarios/README.md) |
| A SIEM this project has no content for | a parser built from the [samples](../integrations/siem/samples/) | [SIEM.md](SIEM.md) |

## The commands on this page

| Command | What it does | Administrator |
| --- | --- | --- |
| `BruceEDR.exe --doctor` | checks the PC and every integration above; changes nothing | no, but it sees more with it |
| `BruceEDR.exe --security-products` | lists the antivirus products and the vendor list | no |
| `BruceEDR.exe --scan <file>` | asks every scanner that is on about one file; the file is left where it is | for Defender's tool and your own scanners |
| `BruceEDR.exe --test-outputs` | sends one marked test event through every output that is on | when the webhook uses a secret file |
| `BruceEDR.exe --set-webhook-secret` | stores the webhook's token where only SYSTEM and administrators can read it | yes |
| `BruceEDR.exe --set-virustotal-key` | stores the VirusTotal API key the same way; `--lookup` and `--submit` are in [SAMPLE_SUBMISSION.md](SAMPLE_SUBMISSION.md) | yes |
| `BruceEDR.exe --selftest` | validates the config, the rule packs and the safe-process lists, and replays every scenario | no |

None of them starts monitoring, and each can run while the service is running.
