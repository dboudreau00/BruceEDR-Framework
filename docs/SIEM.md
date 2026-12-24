# Sending BruceEDR events to a SIEM

BruceEDR writes every event to a file on the PC (`incidents.jsonl`, rolled over to `incidents.1.jsonl` and on at
`telemetry.maxFileMegabytes`, 64 MB by default; a shipper that names the file exactly reads each line once). Only SYSTEM and
administrators can read that file and the audit log, so a shipper has to run as SYSTEM or as an administrator (see
[The three choices](#the-three-choices)). A SIEM (see the
[glossary](GLOSSARY.md)) is where a team looks at the events of many machines at once, and it is the
only copy an attacker who owns the PC cannot edit. This page takes you from a fresh install to "I can
see the event in my SIEM" for Splunk, Elastic, Microsoft Sentinel and Wazuh, and for a plain syslog
server.

**What was tested, plainly.** The sending side (the formats, syslog over UDP, TCP and TLS, the
webhook with its headers, secret and Splunk envelope, and `--test-outputs`) is covered by the
project's test suite against listeners on the same machine. The receiving side was not: no Splunk,
Elasticsearch, Sentinel workspace or Wazuh server was available. Every recipe below is marked
**written from the product documentation, not run against a live instance**. The field names in the
shipped content are checked by tests against what the agent really emits
([how](../integrations/siem/README.md)), but only your SIEM can prove the last step. That is what
step 4 of every recipe is for.

## Who sends the events

Since 3.9 the syslog and webhook outputs are sent by the **Forwarder**, a small program of its own
(`BruceEDR.Forwarder.exe`, the Windows service `BruceEDRForwarder`) that the installer offers as the
feature "Forwarder". The core agent writes the incident file and the audit chain and nothing else; it
hands every event it logs to the Forwarder over a local pipe (see [COMPANIONS.md](COMPANIONS.md)). So:

- To send events to a SIEM, install the Forwarder feature, or run `BruceEDR.Forwarder.exe --install`
  from an administrator prompt. Without it nothing leaves the PC, and the agent says so once when it
  starts (and `BruceEDR.exe --doctor` warns) if an output is switched on.
- The settings below are the same `bruce.config.json` settings as before. The Forwarder reads them
  itself and applies a change a few seconds after you save the file, with no restart.
- It keeps its place: if the Forwarder was stopped for a while it asks the agent for the events it
  missed and sends them, what the agent logged at its own start included, and it says in an event when the agent had already
  forgotten some.
- The last lines of a run are written after the agent has closed its link to the Forwarder, so they
  are in the incident file only: the `shutdown complete.` line and one `WARN` line, with the trigger
  `unconfirmed at shutdown`, for each piece of work the agent stopped before it finished, including
  events the Forwarder had not been handed yet (see
  [INTEGRATIONS.md](INTEGRATIONS.md#3-your-receiver-a-webhook)).
- `BruceEDR.exe --test-outputs` and `--set-webhook-secret` still work: they run the Forwarder's own
  commands. `BruceEDR.Forwarder.exe --status` and `--doctor` say how it is doing.

## The three choices

All of them are under `telemetry` in `bruce.config.json`. The Forwarder picks up a change to any of
them by itself; its log (`C:\ProgramData\BruceEDR\companions\logs\forwarder.log`) says when it did.

**1. The format: what one event looks like.**

| `telemetry.format` | What it is | Use it for |
|---|---|---|
| `native` | BruceEDR's own JSON, one object per line | Splunk, Wazuh, your own parser |
| `ecs` | Elastic Common Schema 8.11 JSON | Elasticsearch and Kibana |
| `ocsf` | OCSF 1.1 Detection Finding JSON | a security data lake that speaks OCSF |
| `cef` | ArcSight Common Event Format, one line | Microsoft Sentinel, ArcSight, QRadar |

The format applies to the incident file, syslog and the webhook together. The audit log always
stays native. While the service monitors, the desktop app follows the incident file only in the
native format: with any other, it says so and shows nothing from the service, so read the findings in
your SIEM. Real events in every format are in
[integrations/siem/samples](../integrations/siem/samples/).

**2. The transport: how the event leaves the PC.**

| Output | Good for | Encrypted | Tells you when it fails |
|---|---|---|---|
| the incident file, read by the SIEM's own agent (Filebeat, a Splunk forwarder, a Wazuh agent) | a PC that already runs that agent; survives a network outage, because the agent catches up | by that agent | that agent does |
| `syslog`, protocol `udp` or `tcp` | a collector on the same trusted network | no | TCP: a refused or broken connection. UDP: nothing |
| `syslog`, protocol `tls` | a collector across a network you do not control | yes | a refused connection or certificate |
| `webhook` | anything with an HTTPS endpoint: Splunk HEC, Elasticsearch | with `https://` | every answer that is not a 2xx |

The incident file and the audit log can be read by SYSTEM and administrators only, because they hold the
command lines, paths and addresses of every account's programs. The SIEM agents named here normally run
as the Windows service account LocalSystem, which can read them; an agent you moved to an account
of its own cannot, unless that account is an administrator. BruceEDR sets these permissions
again at each start and on each new file, so a read permission you add by hand does not last: use the
Forwarder's syslog or webhook output instead.

What happens while the receiver is down (syslog and the webhook). An event that did not reach the receiver at all (no connection, no answer in time, a name that does not resolve) stays first in
line and is tried again, after 1 second and then with a growing wait of up to a minute; the events after it wait behind it. Up to
4,096 events wait in memory; when they are full, the oldest are dropped and counted, and the output is reported as failing. An
answer that is not a success, such as HTTP 400 or 503, is final: that event is counted as lost and the next one is sent. When the
Forwarder stops, it spends at most 3 seconds an output on what still waits, and says in one `WARN` event how many events were
left. After a timeout an event can arrive twice. Syslog over UDP never
learns whether anything arrived. If you cannot lose events, ship the file with the SIEM's agent.

**3. The check.** After any change:

```powershell
& "C:\Program Files\BruceEDR\BruceEDR.exe" --test-outputs
```

It sends one event, marked as a test, to each output that is switched on, and prints per output
where it went and what came back, or what to fix:

```text
[ OK ] event log: C:\Program Files\BruceEDR\incidents.jsonl
       The file can be written. No test line was added to it, so the incident history stays as it is.
[SKIP] audit log: C:\Program Files\BruceEDR\audit.log
       Not written to by this test: only the running agent may append to the tamper-evident chain. ...
[ OFF] syslog: udp 127.0.0.1:514
       telemetry.syslog.enabled is false; nothing was sent.
[FAIL] webhook: https://splunk.example.net:8088
       HTTP 403 Forbidden (the server said: {"text":"Invalid token","code":4})
       What to check: The server refused the credentials. Check the secret ...

Result: 1 output(s) FAILED. The agent's own events are not arriving there either.
```

- It only uses outputs the config switches on, and it builds them exactly as the agent does, so a
  pass means the agent's own events will arrive.
- The test event has level `INFO`, the trigger `BruceEDR output test` and a marker such as
  `bruce-output-test-0a1b2c3d` in its message and incident id. Search your SIEM for the marker.
- It exits with 0 when every output that is on passed, 1 when one failed, 2 when the config could not
  be used (then nothing is sent). It does not start monitoring and can run while the service runs.
- Run it from an administrator prompt when the webhook uses a secret file: only SYSTEM and
  Administrators can read that file.
- It refuses a `bruce.config.json` that a standard user can change, because that file says where
  the events and the secret go.

## Secrets: tokens and API keys

`bruce.config.json` can be read by every user of the PC (it has to be: the desktop app reads it). So
a token never goes in it. BruceEDR refuses a header that looks like a credential under
`telemetry.webhook.headers` and tells you to do this instead:

1. Store the secret. From an administrator prompt:

   ```powershell
   & "C:\Program Files\BruceEDR\BruceEDR.exe" --set-webhook-secret
   ```

   It asks for the token twice without showing it and writes it to
   `C:\ProgramData\BruceEDR\webhook.secret`, readable by SYSTEM and Administrators only. Type the
   token alone, without `Splunk ` or `Bearer ` in front.

2. Point the config at it:

   ```json
   "webhook": {
     "enabled": true,
     "url": "https://splunk.example.net:8088/services/collector/event",
     "secretHeader": "Authorization",
     "secretPrefix": "Splunk ",
     "secretFile": "C:\\ProgramData\\BruceEDR\\webhook.secret"
   }
   ```

   The header sent is `secretHeader: secretPrefix + secret`, here `Authorization: Splunk <token>`.
   Mind the space at the end of the prefix.

What BruceEDR does with the secret:

- It reads the file when the Forwarder starts and again whenever the file changes, so after replacing the secret there is nothing to restart.
- It refuses a secret file that other users can read or change, or that is reached through a link,
  and then sends nothing to the webhook rather than sending without the header.
- It never writes the secret to a log, an event, the output's name or an error message, and removes
  it from anything a server echoes back.
- It sends it only to the host in `url`. Redirects are not followed.
- It does not send it over plain `http://` to another machine. `"allowSecretOverHttp": true` lifts
  that for a lab network, with a warning in the log; anyone on that network can then read the token.

`"secretEnv": "NAME"` reads the secret from an environment variable of the agent's process instead.
On Windows a machine-wide variable can be read by every user, so this is weaker than the file; it is
there for containers and test rigs. A URL that carries a token in its path or query is also readable
by every user of the PC, for the same reason: prefer a header.

The webhook validates the server's certificate and has no switch to stop doing so. A server with a
certificate from a private CA needs that CA in the PC's Local Machine "Trusted Root Certification
Authorities" store.

## Splunk

*Written from the Splunk documentation, not run against a live instance.*

Route: the webhook to Splunk's HTTP Event Collector (HEC).

1. **In Splunk**, turn HEC on and create a token (Settings > Data inputs > HTTP Event Collector).
   Choose the index it may write to. Copy the token.
2. **In Splunk**, install the source types: copy
   [props.conf and transforms.conf](../integrations/siem/splunk/) into an app, for example
   `$SPLUNK_HOME/etc/apps/bruceedr/default/`, and restart Splunk.
3. **On the PC**, store the token with `--set-webhook-secret` (above) and set:

   ```json
   "telemetry": {
     "format": "native",
     "webhook": {
       "enabled": true,
       "url": "https://splunk.example.net:8088/services/collector/event",
       "secretHeader": "Authorization",
       "secretPrefix": "Splunk ",
       "secretFile": "C:\\ProgramData\\BruceEDR\\webhook.secret",
       "envelope": "splunk-hec",
       "hecIndex": ""
     }
   }
   ```

   The envelope wraps each event the way HEC expects: the event under `event`, and beside it `time`
   (the event's own time, to the millisecond), `host`, `source` (`bruceedr`) and `sourcetype`
   (`bruceedr:native`, or `bruceedr:` plus whatever `format` is; `hecSourcetype` overrides it).
   `hecIndex` empty leaves the index to the token's default. See
   [the envelope samples](../integrations/siem/samples/splunk-hec-native.jsonl).
4. **Check.** Wait a few seconds for the Forwarder to pick up the change, run `--test-outputs`, then search Splunk:

   ```text
   sourcetype=bruceedr:native "bruce-output-test-"
   ```

   More searches are in [searches.md](../integrations/siem/splunk/searches.md).

Things that go wrong:

- `HTTP 403 ... Invalid token`: the token, or the prefix. It is `Splunk `, with the space.
- `HTTP 400 ... Incorrect index`: `hecIndex` names an index the token may not write to.
- A certificate error: a new Splunk serves HEC with its own self-signed certificate. Give HEC a
  certificate the PC trusts. Turning SSL off in HEC's global settings also works in a lab, but then
  the URL is `http://` and you need `"allowSecretOverHttp": true`, which sends the token in the clear.
- Other routes: a Splunk Universal Forwarder can monitor `incidents.jsonl` (set
  `sourcetype = bruceedr:native` in its `inputs.conf`) when it runs as Local System or as an administrator, not
  under the restricted account newer installers offer; a syslog collector feeding Splunk can take
  `telemetry.format` `cef` with the `bruceedr:cef` source type.

## Elastic

*Written from the Elastic documentation, not run against a live instance.*

Route: the webhook straight into an Elasticsearch data stream, in ECS format.

1. **In Elasticsearch**, load the pipeline and the template (Kibana > Dev Tools, or curl). The
   bodies are the two files in [integrations/siem/elastic](../integrations/siem/elastic/):

   ```text
   PUT _ingest/pipeline/logs-bruceedr.detection
   { ...contents of ingest-pipeline.json... }

   PUT _index_template/logs-bruceedr.detection
   { ...contents of index-template.json... }
   ```

   The template matches `logs-bruceedr.detection-*`, creates a data stream, maps every field the
   ECS format writes, and has priority 500 so that it wins over the built-in `logs-*-*` template.
2. **In Elasticsearch**, create an API key that may write there (Kibana > Stack Management > API
   keys), with the index privileges `auto_configure` and `create_doc` on
   `logs-bruceedr.detection-*`. Copy the **encoded** form of the key.
3. **On the PC**, store the encoded key with `--set-webhook-secret` and set:

   ```json
   "telemetry": {
     "format": "ecs",
     "webhook": {
       "enabled": true,
       "url": "https://elasticsearch.example.net:9200/logs-bruceedr.detection-default/_doc",
       "secretHeader": "Authorization",
       "secretPrefix": "ApiKey ",
       "secretFile": "C:\\ProgramData\\BruceEDR\\webhook.secret",
       "envelope": "none"
     }
   }
   ```

   Each event is one `POST /logs-bruceedr.detection-default/_doc`; Elasticsearch answers 201.
4. **Check.** Wait a few seconds for the Forwarder to pick up the change, run `--test-outputs`, then in Kibana create a data view for
   `logs-bruceedr.detection-*` and search:

   ```text
   labels.incident_id : bruce-output-test-*
   ```

   More queries are in [queries.md](../integrations/siem/elastic/queries.md).

Notes:

- The data stream name starts with `logs-`, so Elastic Security's default index patterns include it.
  Events BruceEDR warns about or decides to contain have `event.kind: alert`; everything else is
  `event.kind: event`.
- Other route: Filebeat or Elastic Agent on the PC reading `incidents.jsonl`, running as LocalSystem or as an
  administrator. A Filebeat input is in
  [filebeat.yml](../integrations/siem/elastic/filebeat.yml). Use one route, not both.
- `event.id` is a hash of the event's content. It is not used as the document id here, because a
  repeated identical event would then be refused with a 409 and reported as a failing output.

## Microsoft Sentinel

*Written from the Microsoft documentation, not run against a live workspace.*

Route: CEF over syslog to a Linux log forwarder that runs the Azure Monitor Agent (AMA), into the
`CommonSecurityLog` table. Sentinel has no listener of its own for syslog; the forwarder is part of
Microsoft's design.

1. **In Sentinel**, install the "Common Event Format" solution from the Content hub, open the
   **Common Event Format (CEF) via AMA** connector, and create a data collection rule for your
   forwarder VM. Under facilities, collect **LOG_USER** at **LOG_INFO** or lower: BruceEDR sends
   facility `user`, with the severities `alert`, `error`, `warning`, `notice` and `info`.
2. **On the forwarder**, run the installation script the connector page shows. It makes rsyslog or
   syslog-ng listen on port 514 (TCP and UDP) and hand messages to the agent.
3. **On the PC**, set:

   ```json
   "telemetry": {
     "format": "cef",
     "syslog": { "enabled": true, "host": "forwarder.example.net", "port": 514, "protocol": "tcp", "appName": "BruceEDR" }
   }
   ```

   Across a network you do not control, set up TLS on the forwarder's syslog daemon as Microsoft's
   prerequisites describe, and use `"protocol": "tls"` with port 6514 here
   ([TLS settings](../integrations/siem/generic-syslog.md)).
4. **Check.** Wait a few seconds for the Forwarder to pick up the change, run `--test-outputs`, wait a few minutes for ingestion, then in
   Logs:

   ```text
   CommonSecurityLog
   | where DeviceVendor == "BruceEDR"
   | where DeviceCustomString4 startswith "bruce-output-test-"
   ```

5. **Add the content** from [integrations/siem/sentinel](../integrations/siem/sentinel/): save
   `BruceEDR-parser.kql` as a function named `BruceEDR`, and create scheduled analytics rules from
   `analytic-rule-contained.kql` and `analytic-rule-not-contained.kql` (each file starts with the
   settings to use).

How the CEF fields land, by Microsoft's CEF mapping: the level is in `LogSeverity` (9 for a
containment verdict, which in monitor mode, the default, stops nothing (the trigger `Process contained` is what says a program
was stopped), 6 for a warning, 3 for an action, 1 for information, 0 for an agent error), the
trigger in `DeviceAction`, the score in `DeviceCustomNumber1`, the ATT&CK technique ids in
`DeviceCustomString1`, the rule ids in `DeviceCustomString2`, the reasons in `DeviceCustomString3`
and the incident id in `DeviceCustomString4`. The parser gives them their BruceEDR names.

Notes:

- CEF has no slot for the full command line; BruceEDR leaves it out of CEF. For command lines in
  Sentinel, send `"format": "native"` instead, collect it with the **Syslog via AMA** connector into
  the `Syslog` table, and use `BruceEDR-syslog-parser.kql`. Do not collect the same facility through
  both connectors: Microsoft documents that this ingests every event twice.
- Whether the agent removes CEF's escaping (`\\` for a backslash in a Windows path) on ingestion was
  not verified.

## Wazuh

*Written from the Wazuh documentation, not run against a live instance.*

Route: the Wazuh agent on the same PC reads the incident file (its service has to run as LocalSystem or as an
administrator to be allowed to). Nothing leaves the PC except through
the Wazuh agent's own encrypted channel, and nothing is lost while the server is unreachable.

1. **On the PC**, keep `"format": "native"` (the default) and add this inside `<ossec_config>` in
   the Wazuh agent's `ossec.conf` (`C:\Program Files (x86)\ossec-agent\ossec.conf`), then restart the
   Wazuh agent:

   ```xml
   <localfile>
     <location>C:\Program Files\BruceEDR\incidents.jsonl</location>
     <log_format>json</log_format>
     <label key="@source">bruceedr</label>
   </localfile>
   ```

   Wazuh's built-in JSON decoder turns every property of the event into a field.
2. **On the Wazuh server**, copy
   [bruceedr_rules.xml](../integrations/siem/wazuh/bruceedr_rules.xml) to `/var/ossec/etc/rules/`
   and restart the manager.
3. **Try the rules before trusting them.** On the server, run `/var/ossec/bin/wazuh-logtest` and
   paste a line from [samples/native.jsonl](../integrations/siem/samples/native.jsonl). Phase 2
   should list `Level`, `Trigger` and the other fields; phase 3 should name a rule between 100700
   and 100711.
4. **Check.** A test event from `--test-outputs` is not written to the incident file, so for this
   route the check is a real event: start the agent and look for rule 100701 (level 2, visible in
   the archives when `logall` is on), or wait for the first warning (rule 100705).

Other route: syslog from BruceEDR to the Wazuh server (`<remote>` with
`<connection>syslog</connection>`, which also needs `<allowed-ips>`). Wazuh's syslog listener is
UDP or TCP only, not TLS, so this suits a trusted network. Add
[bruceedr_decoders.xml](../integrations/siem/wazuh/bruceedr_decoders.xml) to
`/var/ossec/etc/decoders/`; how a given Wazuh version pre-decodes an RFC 5424 line was not verified,
and the file says how to adjust it with `wazuh-logtest`. With this route `--test-outputs` does reach
Wazuh, as rule 100702.

## Anything else that speaks syslog

[integrations/siem/generic-syslog.md](../integrations/siem/generic-syslog.md) describes exactly what
is on the wire for `udp`, `tcp` and `tls`, the TLS settings, and receiver examples for rsyslog,
syslog-ng and Graylog.

## Settings reference

`telemetry.syslog`:

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | send events to a syslog server |
| `host`, `port` | `127.0.0.1`, `514` | where; TLS syslog normally listens on 6514 |
| `protocol` | `udp` | `udp`, `tcp` or `tls` |
| `appName` | `BruceEDR` | the app name in the syslog header; no spaces |
| `tlsValidateCertificate` | `true` | `tls` only: check the server's certificate against the PC's trusted roots and the host name |
| `tlsServerName` | empty | `tls` only: the name the certificate carries, when it is not `host` |
| `tlsCertificateSha256` | empty | `tls` only: accept exactly the certificate with this SHA-256 fingerprint, and no other |

`telemetry.webhook`:

| Setting | Default | Meaning |
|---|---|---|
| `enabled`, `url` | `false`, empty | POST each event to this address. A login in it (`https://user:password@host/`) is sent as a Basic `Authorization` header and is never shown in a log, a status or an event, but every user of the PC can read the config file: use `secretHeader` and `secretFile` instead |
| `headers` | none | extra headers that are not secrets: `[ { "name": "X-Tenant", "value": "lab" } ]` |
| `secretHeader` | empty | the header that carries the secret, for example `Authorization` |
| `secretPrefix` | empty | text before the secret: `Splunk `, `ApiKey `, `Bearer ` |
| `secretFile` | empty | the protected file that holds the secret (`--set-webhook-secret` writes it) |
| `secretEnv` | empty | or the name of an environment variable that holds it |
| `allowSecretOverHttp` | `false` | allow the secret header, or a login in the address, over plain http to another machine |
| `envelope` | `none` | `none`, or `splunk-hec` to wrap events for Splunk's HTTP Event Collector |
| `hecSourcetype`, `hecSource`, `hecIndex` | `bruceedr:<format>`, `bruceedr`, the token's default | `splunk-hec` only |

## Limits worth knowing

- No output is acknowledged end to end. BruceEDR knows what the transport tells it: an HTTP status,
  a refused connection, a refused certificate. An output that starts failing is one `ERROR` event in
  the agent's log and incident file, and is listed under `sinkProblems` in the
  [control API](CONTROL_API.md)'s status until it works again. The Forwarder's own log
  (`forwarder.log`) says it at once and then, while it keeps failing, again after 1 minute, 2, 4 and
  so on, at most once an hour; its status file (`BruceEDR.Forwarder.exe --status`) has the latest
  count of lost events all the time.
- Syslog that is on with an empty `host` sends nothing, and the Forwarder's status says so.
- Events are sent one at a time, in order, each with a 10 second limit. A slow receiver slows the
  queue, never detection.
- Syslog over TLS does not present a client certificate.
- The version inside CEF events (the header's Device Version) and OCSF events
  (`metadata.product.version`) is the BruceEDR release that sent the event, for example `3.7.0`.
  Up to 3.6.0 it was a fixed `2.0.0` whatever the release: a search or rule that matched on
  `2.0.0` needs changing. The sample files carry the placeholder `0.0.0` so they do not change
  with every release. The layout versions are separate and say their own: `ecs.version` 8.11.0,
  OCSF `metadata.version` 1.1.0, `CEF:0`.
- The command line in an event is already redacted (secrets, user names, long encoded runs) and cut
  at 4096 characters. Secrets are also removed from the reasons, which keep file paths whole. Redaction
  is pattern-based: a password typed as a bare argument that no switch or program name marks can remain.
