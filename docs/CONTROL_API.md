# The control API

A small HTTP API on the PC itself, for scripts, dashboards and automation: read what the agent sees,
and (only if you switch it on) suspend, release or end a process. It is **off by default**.

It is deliberately small. Read "What the API can never do" before you build on it.

## Switch it on

Under `api.control` in `bruce.config.json`:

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

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | listen at all |
| `address` | `127.0.0.1` | must be this PC (`127.0.0.1`, `::1`, or `localhost` for both); anything else is refused at start and the agent runs without the API |
| `port` | `8787` | 1024 to 65535 |
| `token` | empty | the bearer token; leave it empty (see below) |
| `allowActions` | `false` | allow the three state-changing routes; read-only without it |

These settings apply as soon as the config file is saved: turning `allowActions` off does not wait
for a restart. The agent must be running (the service, or the console agent); the API is part of it.

## Authentication

Every route except the health check needs the header `Authorization: Bearer <token>`.

**Leave `token` empty.** The agent makes a new random token (64 hex characters) every time it
starts and writes it to `C:\ProgramData\BruceEDR\control.token`, which only SYSTEM and
Administrators can read. Since 3.7.2 a token typed into `bruce.config.json` is refused and the API
does not start: that file can be read by every user of the PC, and whoever holds the token can use
every route that is switched on. The API also refuses to start when it cannot make `control.token`
private.

Read the token from an administrator prompt:

```powershell
$token = (Get-Content "C:\ProgramData\BruceEDR\control.token").Trim()
$headers = @{ Authorization = "Bearer $token" }
$api = "http://127.0.0.1:8787"
```

A missing or wrong token gets `401` with `{"error":"unauthorized"}`. The token is never part of any
response, event or log line.

## Routes

All answers are JSON (`application/json; charset=utf-8`), except `/api/v1/metrics`, which answers
in Prometheus text. All carry `Cache-Control: no-store`. Paths are matched without regard to case; a
trailing slash is ignored. No route reads a request body.

| Method and path | Token | What it returns |
|---|---|---|
| `GET /health` (also `/api/v1/health`) | no | `{"status":"ok","version":"..."}`: the agent is up, and which BruceEDR release it is |
| `GET /api/v1/status` | yes | what the agent is doing and what it cannot see, and its `mode` (`monitor` or `enforce`) |
| `GET /api/v1/events?limit=N` | yes | the most recent events, newest first |
| `GET /api/v1/profiles` | yes | the flagged processes: at or above the warn score, with a contain verdict, or frozen by an analyst, including ones that have exited since |
| `GET /api/v1/profiles?contained=true` | yes | only the processes with a contain verdict; in monitor mode nothing was done to them |
| `GET /api/v1/profiles/{pid}` | yes | the process the agent follows under that pid now, whatever its score, and its lineage |
| `GET /api/v1/rules` | yes | the loaded detection rules and any rule errors |
| `GET /api/v1/attack` | yes | ATT&CK techniques: how many rules cover each, how many processes showed each |
| `GET /api/v1/surface` | yes | the network endpoints programs on this PC were seen talking to |
| `GET /api/v1/metrics` | yes | counters in Prometheus text format |
| `GET /api/v1/audit/verify` | yes | re-checks the tamper-evident audit log |
| `GET /api/v1/scout/test?name=NAME.exe` | yes | a Scout dry run for that program name; runs nothing |
| `POST /api/v1/actions/suspend/{pid}` | yes, and `allowActions` | freeze a process |
| `POST /api/v1/actions/resume/{pid}` (or `release`) | yes, and `allowActions` | let a frozen process run again |
| `POST /api/v1/actions/kill/{pid}` (or `terminate`) | yes, and `allowActions` | end a process |

### Status

```powershell
Invoke-RestMethod "$api/api/v1/status" -Headers $headers
```

```text
curl -s -H "Authorization: Bearer %TOKEN%" http://127.0.0.1:8787/api/v1/status
```

`version` is the BruceEDR release that is running (the same number `/health`, the CEF header and
OCSF `metadata.product.version` carry).

The fields: `product`, `version`, `startedUtc`, `uptimeSeconds`, `machine`, `monitors`,
`engineAlive`, `engineAnswering` (false when the detection engine did not answer within 10 seconds; `trackedProcesses`
and `surfaceEndpoints` are then `null`), `notMonitoring`, `monitorProblems`, `coverageGaps`, `sinkProblems`,
`trackedProcesses`, `detectionRules`, `ruleErrors`, `indicators`, `surfaceEndpoints`, `vaultEnabled`,
`isolationActive` (BruceEDR has this PC isolated, also after a restart), `signals`, `dropped`, `eventsLost` (events
Windows threw away before BruceEDR could read them, not in `dropped`), `buffersLost` (whole buffers of events Windows threw
away because BruceEDR read too slowly; each held many events and Windows does not say how many, so they are not in
`eventsLost`), `warns`, `quarantines`, `scout` (Scout's state, read
only), `securityProducts` (the antivirus products Windows reports and their state, as
`BruceEDR.exe --security-products` prints them) and `defenderEvents` (`reading`, `off`, or
`not available: ...` with the reason: whether Microsoft Defender's detections are being read, see
[AV_COEXISTENCE.md](AV_COEXISTENCE.md)).

A dashboard should not show "healthy" from a 200 alone. Look at `engineAlive` and `engineAnswering`, at `notMonitoring`
(empty when all is well), at `monitorProblems` and `coverageGaps` (what the agent is blind to), and
at `sinkProblems` (an output that is failing: the incident log, the audit log, or syslog or the webhook as the Forwarder reports it: see [SIEM.md](SIEM.md)).

### Events

```powershell
Invoke-RestMethod "$api/api/v1/events?limit=20" -Headers $headers |
    Select-Object TimeUtc, Level, Process, Pid, Score, Trigger
```

An array of events in BruceEDR's native shape, the same properties as a line of `incidents.jsonl`
(see [the samples](../integrations/siem/samples/native.jsonl)), whatever `telemetry.format` is.
`limit` defaults to 100 and is capped at 1000; the agent keeps the most recent events in memory for
this, so it is a live feed, not the history. For history, read the incident file or your SIEM.

### Profiles

```powershell
$contained = Invoke-RestMethod "$api/api/v1/profiles?contained=true" -Headers $headers
$contained | Select-Object Pid, Generation, ProcessName, Score, Containment, IncidentId
```

`Contained` says that the process reached the contain score, not that anything stopped it. `Containment` says what happened, in
the word the app shows: `Contained` (frozen or ended), `Would contain` (monitor mode, nothing was done), `Would not contain` (monitor
mode, and enforce mode would not have frozen it either, for the reason in `WouldNotContain`), `Not contained` (enforce mode, and it
was not frozen) or empty (no contain verdict). `ContainmentSkipped` true is the same fact as a flag: the process was left running.

Each profile has, among others, `Pid`, `Generation`, `ProcessName`, `ImagePath`, `Score`, `Trusted`
and `Contained`. `Score` is what was counted; for a program a trusted publisher signed, `TrustDiscount`
is what the verdict takes off it (the reason listed as `[-30] Signed by a trusted publisher`) and
`VerdictScore` is the score the verdict was decided on. `GET /api/v1/profiles/{pid}` returns
`{"profile": ..., "lineage": ...}`, or
`{"error":"no tracked process","pid":N}` (still with status 200) when the agent is not following
that pid. When a flagged process has exited and nothing the agent follows runs under its pid, the answer
is that process, with `Exited` true and, once its pid has passed on, an empty lineage. When another program runs under the pid now, the
answer is that program; the one that ended is still in the list, under its own `Generation`.

`CommandLine`, `Reasons` and `ReasonLog` are redacted the way events are: passwords, tokens, user names and the machine name are
replaced, and a very long command line is cut. `Pid`, `Generation`, `ImagePath` and `StartedUtc` are given as they are.

### Metrics

```text
curl -s -H "Authorization: Bearer %TOKEN%" http://127.0.0.1:8787/api/v1/metrics
```

Prometheus text, sent as `text/plain; version=0.0.4; charset=utf-8`, the content type of the
Prometheus text exposition format, so a scraper reads it without extra settings. (Up to 3.6.0 the
reply was labelled `application/json`; a scrape job that set a fallback scrape protocol for that no
longer needs it.) When `telemetry.enableMetrics` is `false` the route answers with a single comment
line and no series. The route needs the bearer token like every other: give the scrape job the token
(`authorization` with `credentials_file`, or a `bearer_token_file`), and run the scraper on the same
PC or behind the tunnel described below, because the API listens on loopback only. An error
(`401`, `405`, `500`) is the JSON error object every route gives.

### Audit verification

```powershell
Invoke-RestMethod "$api/api/v1/audit/verify" -Headers $headers
```

`{"ok":true|false,"state":"intact|broken|not-checked","message":"..."}`. A log that fails verification is
still a `200`: the question was answered, and the answer is no. `ok` is `true` only when the whole chain was
read and every record is in order. Alert on `ok` being `false`, not on the status code, and read `state`
to see which case it is:

| `state` | `ok` | Meaning |
|---|---|---|
| `intact` | `true` | the check ran and passed |
| `broken` | `false` | a record was changed or is missing, or the key or the head anchor is gone |
| `not-checked` | `false` | the log, its key or its anchor could not be read (another program holds it), so nothing is known; ask again |

The check reads the file this run writes. A new `telemetry.auditPath` counts from the next start.

### Actions

Off unless `allowActions` is `true`; until then every action route answers `403`.

```powershell
$p = $contained[0]
Invoke-RestMethod "$api/api/v1/actions/resume/$($p.Pid)?generation=$($p.Generation)" -Method Post -Headers $headers
```

```text
curl -s -X POST -H "Authorization: Bearer %TOKEN%" "http://127.0.0.1:8787/api/v1/actions/suspend/6184?generation=3"
```

The answer is `{"ok":true|false,"verb":"...","pid":N,"message":"..."}`: `200` when the action was
carried out, `409` when it was well formed but not carried out, with the reason in `message` (the
process is gone, it is a protected system process, the pid now belongs to another process).

**Send `generation`.** Windows hands a pid to a new process soon after the old one exits. The
`Generation` of a profile names the one process you looked at; with it, an action aimed at a pid
that has since been reused is refused instead of hitting a bystander. Without it the action applies
to whatever holds the pid now.

Every action, done or refused, is recorded as an `ACTION` event (`Analyst action`,
`Analyst action incomplete` or `Analyst action failed`) in the incident file, the audit log and
every output, so the SIEM shows what was done to which process and when. The API does not know which
person sent the request: it has one token.

## Status codes

| Code | Meaning |
|---|---|
| `200` | answered. For queries that can say "no" (`audit/verify`, an unknown pid) read the body |
| `400` | the request is malformed: a pid, `limit` or `generation` that is not a positive whole number, a missing `name` |
| `401` | no token, or the wrong one |
| `403` | an action route while `allowActions` is off |
| `404` | no such route |
| `405` | the route exists but not for this method (`GET` on an action, `POST` on a query) |
| `409` | an action that was understood and not carried out |
| `500` | the agent failed to produce the answer; the body says only `internal error`, never the detail |
| `503` | more than 8 requests in flight; retry after the `Retry-After` seconds |

Errors are `{"error":"..."}`.

## What the API can never do

These are not settings. There is no route for them.

- **Be reached from another machine.** It binds to this PC only and refuses any other address,
  including the wildcard forms. To use it remotely, tunnel to it (SSH, or a reverse proxy that you
  authenticate yourself); the API has no TLS and one shared token, so do not simply forward the port.
- **Change the configuration**: not the response mode (monitor or enforce), not a threshold, not the
  watchlist, the allowlist or the safe-process lists, not the outputs. Configuration is the file,
  which only an administrator can change.
- **Add, change, disable or reload a detection rule.**
- **Arm, edit, acknowledge or unlock Scout.** It can read Scout's state and dry-run a rule; a dry
  run executes nothing.
- **Start or stop the agent, the service or the driver, or uninstall anything.**
- **Isolate the host, add or remove firewall rules, quarantine a file or release one from the
  vault, collect a triage package.** The three process actions are the whole of what it can do.
- **Act on a process the agent refuses to touch.** The same guards apply as in the desktop app:
  system-critical and safe-listed processes are refused, and the answer says why.
- **Read a file, run a command, or return the token, the vault key or any other secret.**
- **Tell callers apart.** One token, no users, no roles. Give the token only to something you would
  let press Suspend and End in the desktop app once `allowActions` is on.

## Hardening checklist

- Leave it off on machines where nothing uses it.
- Leave `token` empty so it is random per start and lives in the protected file.
- Keep `allowActions` off for dashboards; a read-only consumer never needs it.
- Other local users can reach `127.0.0.1:8787`. The token is what stops them, so do not copy it into
  a script or scheduled task that standard users can read.
- Watch `ACTION` events in your SIEM for actions nobody on the team took.
