# Sample lookup and submission: VirusTotal and UnpacMe

BruceEDR watches behaviour. When it flags a program, a second question is often "does anyone else
know this file?". This page covers the two services BruceEDR can ask: **VirusTotal**, which runs a
file past many antivirus engines, and **UnpacMe**, an unpacking service. Both are **off by default,
every part of them**: nothing leaves the PC until you switch a service on and give it an API key.

It is part of the integrations map in [INTEGRATIONS.md](INTEGRATIONS.md). The local antivirus
second opinion, which never sends anything anywhere, is in [AV_SCANNING.md](AV_SCANNING.md).

## Two levels, kept apart

| | Hash lookup | Upload |
| --- | --- | --- |
| What leaves the PC | the file's SHA-256 (64 hexadecimal characters) | the whole file and its name |
| What the service learns | that someone has a file with that hash | the file itself, for good |
| Automatic? | only if you turn on `lookupOnVerdict` | never: one file, one click or command, one confirmation |
| Switch | `enabled` | `enabled` and `allowUpload` |

A hash lookup is the safe first step. If VirusTotal has seen the file, you get its verdicts without
sending anything but the hash. If it has not, the answer is **unknown, not clean**, and an upload is
the only way to get engines to look.

## Privacy and the terms: read before you switch anything on

- **An uploaded file is shared and cannot be taken back.** Under VirusTotal's terms a submitted
  file is shared with its security partners, the reports on it are public to the VirusTotal
  community, and file contents can be shared with VirusTotal's premium customers. You cannot
  delete it afterwards.
- **Never upload documents, mail, or anything that may hold personal or company data.** Upload
  only a program you believe is malicious. VirusTotal's terms ask you not to submit confidential
  or commercially sensitive data or anyone's personal data.
- **The free public API is for non-commercial use.** VirusTotal says the public API must not be used
  in commercial products or services, nor in business workflows that do not contribute new files.
  Check the current [VirusTotal terms of service](https://docs.virustotal.com/docs/terms-of-service)
  and your organisation's rules **before using it at work**.
- **UnpacMe:** its own terms on sharing and keeping samples could not be read for this version (see
  "What could not be confirmed" below). Treat an upload there as public and permanent until you
  have read them yourself.

The confirmation BruceEDR shows before every upload says the same thing, beside the file's name,
size and SHA-256 and the service it goes to.

## What each service is

**VirusTotal** (`www.virustotal.com`, API v3) keeps reports on files: how many antivirus engines
call a file malicious, a suggested threat label (for example `trojan.example`), family names, and
when the file was first seen. BruceEDR uses three of its calls:

| Call | What BruceEDR does with it |
| --- | --- |
| `GET /api/v3/files/{sha256}` | the hash lookup; HTTP 404 means VirusTotal has no report (unknown, not clean) |
| `POST /api/v3/files` | the upload, as `multipart/form-data` with the file in the field `file`, at most 32 MB |
| `GET /api/v3/analyses/{id}` | polls the upload's analysis until its status is `completed`, or five minutes pass |

The key travels in the `x-apikey` header and nowhere else. Files over 32 MB need VirusTotal's
separate large-file upload address; BruceEDR does not use it and refuses such a file instead.

**UnpacMe** extracts the payloads packed inside a sample and reports their hashes and
classifications: useful for a packed program BruceEDR flagged as "looks packed". In this version
BruceEDR has the settings, the protected key file and the doctor check for it, and **sends nothing
to it**: switching it on is accepted and does nothing but say so. The reason is below.

## Get and set a key

1. **VirusTotal:** create a free account on the VirusTotal site, open your profile, and copy the API
   key. A free key is a public API key with the limits below.
2. From an **administrator** prompt in the BruceEDR folder:

   ```powershell
   .\BruceEDR.exe --set-virustotal-key
   ```

   It asks for the key twice without showing it and writes it to
   `C:\ProgramData\BruceEDR\virustotal.key`, a file only SYSTEM and Administrators can read.
   `--set-unpacme-key` does the same for UnpacMe (`unpacme.key`). The desktop app's Integrations
   page has a **Set key** button per service that writes the same file.
3. Switch the service on in `bruce.config.json` (below) and run `BruceEDR.AvBridge.exe --doctor`.

The key is **never** in `bruce.config.json`, which every user of the PC can read, and never in a
log, an event, an error message, the desktop app or a report. Anything in the `integrations.samples`
section that looks like a key is a config error and is not used; if that happens, treat the key as
seen by others and make a new one. A key file that a standard user can read stops the service
(nothing is sent) until it is written again with the command above.

Instead of a file you can name an environment variable in `keyEnv` (its name, never the key). A
service reads its environment when it starts, so set it for the machine and restart BruceEDR.

## Configuration

Everything sits under `integrations.samples`. The shipped config has this, all off:

```json
{
  "integrations": {
    "samples": {
      "virusTotal": {
        "enabled": false,
        "keyFile": "",
        "keyEnv": "",
        "lookupOnVerdict": false,
        "allowUpload": false,
        "detectedMinEngines": 3,
        "detectedScore": 40,
        "maxUploadBytes": 33554432,
        "minutelyLimit": 4,
        "dailyLimit": 500
      },
      "unpacMe": {
        "enabled": false,
        "keyFile": "",
        "keyEnv": "",
        "allowUpload": false,
        "maxUploadBytes": 33554432
      }
    }
  }
}
```

| Setting | Default | What it does |
| --- | --- | --- |
| `enabled` | false | nothing is sent to the service while this is false |
| `keyFile` | empty | the protected key file; empty means the file the set-key command writes |
| `keyEnv` | empty | the **name** of an environment variable that holds the key, used when `keyFile` is empty |
| `lookupOnVerdict` | false | when a process reaches a verdict, look its program file's SHA-256 up, once per file content |
| `allowUpload` | false | when false, "Submit sample..." and `--submit` refuse |
| `detectedMinEngines` | 3 | engines that must call the file malicious before points are added (1 to 100) |
| `detectedScore` | 40 | points added once to the process when that many engines agree; 0 records and adds nothing |
| `maxUploadBytes` | 33554432 | a larger file is not uploaded; at most 32 MiB, VirusTotal's direct upload limit |
| `minutelyLimit` | 4 | requests a minute BruceEDR allows itself; the public API's limit |
| `dailyLimit` | 500 | requests a day (UTC) BruceEDR allows itself; the public API's limit |

Raise the two limits only for a paid key whose limits you know. Out-of-range numbers are pulled back
into range and said, as everywhere else in the config.

## How a result is used

- Every lookup and every upload is **one event in every sink** (the event log, syslog, the webhook):
  the service, the SHA-256, the result, the report link and who started it. It carries the incident
  id when it is about a process, so it appears in that incident. It never carries the key.
- A result **adds points only at or above the threshold**: `detectedMinEngines` engines call the file
  malicious, and `detectedScore` is above 0. The points go to the process once, through the same path
  as the antivirus second opinion, so a VirusTotal detection and a local antivirus detection count
  once together, not twice.
- **Nothing is ever subtracted.** Fewer engines than the threshold, zero engines, or "unknown" leave
  the score as it is: a clean report is not proof that a program is harmless.
- A lookup on a verdict runs on its own thread from a short queue. Containment never waits for it;
  when the queue is full the lookup is dropped (and that is an event too), never the verdict.

## The buttons and the commands

**In the desktop app**, while monitoring runs in the app:

- **Dashboard**, right-click a process row (or its "More" button): **Look up hash** (when VirusTotal
  is on) sends the program file's SHA-256. **Submit sample...** (when `allowUpload` is on) reads the
  file, then shows a dialog with the file name, folder, size, SHA-256, the service and what will be
  shared, with **Submit** and **Cancel** (Cancel is the default). The answer appears under the row's
  details and in the incident. Both are off during a replay.
- **Integrations** page, "Sample lookup and submission": each service's state (off, on without a
  usable key, ready), the limits and today's number of requests, as the antivirus bridge reports it,
  whether uploads are allowed, and **Set key**.

**At the command line** (none of these starts monitoring):

| Command | What it does | Administrator |
| --- | --- | --- |
| `BruceEDR.exe --set-virustotal-key` | stores the VirusTotal key in its protected file | yes |
| `BruceEDR.exe --set-unpacme-key` | stores the UnpacMe key in its protected file | yes |
| `BruceEDR.exe --lookup <file or sha256>` | looks one SHA-256 up; given a file, hashes it first and sends only the hash | yes, to read the key file |
| `BruceEDR.exe --submit <file> --service virustotal` | shows the confirmation, asks you to type `yes`, then uploads | yes |

`--submit` refuses when `allowUpload` is false, before reading the file. `--yes` skips the question
(for scripts); the confirmation text is still printed. Exit codes for `--lookup` and `--submit`: 0
not flagged or unknown, 3 detected, 2 not sent or failed. Both commands run only on a config file
that only administrators can change, because it decides which key file is read and where the events
go.

`BruceEDR.AvBridge.exe --doctor` has a section per service: off (fine), on with no key that can be read (a
problem: nothing is sent), on and ready, and a warning whenever uploads are allowed.

## Limits, on BruceEDR's side

BruceEDR keeps to `minutelyLimit` and `dailyLimit` before anything leaves the PC. A request that
would break the minute limit waits for a free slot and says how long; one that would break the day
limit is not sent and says why. Every request counts: a lookup, an upload, and each poll of an
upload's analysis (spaced at least 20 seconds apart).

The day's count (UTC day) is shared by the antivirus bridge and every command line run on this PC, the
desktop app's lookups included, and survives a restart. It is kept in
`%ProgramData%\BruceEDR\companions\avbridge.requests.json`, which holds a date and a number only. A
window that is not an administrator's cannot write there and counts for itself. The minute limit is
kept per process. Other PCs using the same key are not counted, so VirusTotal's own quota is the one
that finally decides; a refusal from it (HTTP 429) is reported as such.

While the bridge runs, today's number is on the Integrations page ("12 of 500 requests used today"),
in `BruceEDR.exe --doctor` and in the bridge's status file (`virusTotalRequests`,
`virusTotalRequestsDay`, `virusTotalDailyLimit`). A stopped bridge gives no number, and a number for
another day is not shown.

All calls go through BruceEDR's one HTTP client with a policy that allows only `www.virustotal.com`,
over https, with no redirects followed and the size of an answer capped. There is no second HTTP
client.

## What was tested

- **No live service is called by the test suite.** Every request goes to a fake transport that
  answers what the test says: a file found above and below the threshold, unknown (404), the rate
  limits on BruceEDR's side, VirusTotal's quota and server errors, an upload and its polling, the
  size cap, a file that changed after it was confirmed, the key never appearing in an event, a log
  line or an error (also when the service echoes it back), a key file a standard user can read, uploads
  refused while `allowUpload` is off, and nothing sent at all while a service is off. One test runs a
  verdict lookup through the real engine host and checks that a detection at the threshold lifts the
  verdict and one below it changes no score.
- **A live check with a real key** belongs in a lab virtual machine, with a harmless test file first.
  Until one is recorded in the changelog, treat the VirusTotal path as written from VirusTotal's
  documentation and not yet run against the live service.

## What was checked, and what could not be confirmed

Checked against VirusTotal's own documentation (docs.virustotal.com) for this version:

- the three calls above, the `x-apikey` header, the `file` form field, and the analysis id in the
  upload's answer;
- the 32 MB direct upload limit, and the separate large-file address for bigger files;
- the analysis status values `queued`, `in-progress` and `completed`, and the engine counts
  (`malicious`, `suspicious`, `undetected`, `harmless`, and the timeouts and failures that are not
  verdicts);
- the error codes: 404 not found, 401 for a wrong key, 429 for a used-up quota;
- the public API limits of 4 requests a minute and 500 a day, and that it is not for commercial use;
- what happens to a submitted file: shared with partners and, its contents, with premium customers;
  the reports are public.

Not confirmed from VirusTotal's documentation: the exact wording of the **current** terms of service
(the page could not be read as text; the sharing and personal data points above come from VirusTotal's
"How it works" page and its earlier terms), and the address of the web page for a hash
(`https://www.virustotal.com/gui/file/<sha256>`), which follows the site's own links.

**UnpacMe could not be confirmed.** Its API documentation pages could not be read. The API host
`api.unpac.me`, the `/api/v1` paths and an `Authorization` header with the key appear only in
client libraries written by others, which disagree on the header's format, and no statement of
UnpacMe's file size limit, quota, or terms on sharing and keeping samples was found. Rather than
guess, this version ships the UnpacMe settings, the protected key file, the doctor line and this
page, and never sends anything to UnpacMe. When its documentation can be read and quoted here, the
client can be added in the same shape as VirusTotal's.
