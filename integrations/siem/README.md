# SIEM content for BruceEDR

Ready-made configuration for the products people most often send BruceEDR events to. The start to
finish recipe for each one is in [docs/SIEM.md](../../docs/SIEM.md); this folder holds the files those
recipes use.

| Folder | Product | What is in it | BruceEDR format it expects |
|---|---|---|---|
| [splunk/](splunk/) | Splunk Enterprise or Cloud | `props.conf`, `transforms.conf`, sample searches | any; `native` or `ecs` over HEC is the simplest |
| [elastic/](elastic/) | Elasticsearch and Kibana | index template, ingest pipeline, a Filebeat input, sample queries | `ecs` |
| [sentinel/](sentinel/) | Microsoft Sentinel | KQL parsers and two analytics rule samples | `cef` (or `native`) over syslog |
| [wazuh/](wazuh/) | Wazuh | rules, and a decoder for the syslog route | `native` |
| [generic-syslog.md](generic-syslog.md) | rsyslog, syslog-ng, Graylog, anything else | what is on the wire, and receiver examples | any |
| [samples/](samples/) | all | example events in every format (`User` is empty in the core's own detections) | |

## How this content is kept honest

- **The samples are generated, not written.** A test in the BruceEDR repository
  (`SiemSamplesTests`) renders a fixed set of events through the same formatter, syslog and Splunk
  envelope code the agent runs, and fails when a file in `samples/` differs from what that code emits.
- **The content is checked against the samples.** A second test (`SiemContentTests`) reads the files
  in this folder and fails when one names a field the formatters do not write, when the Elastic
  template does not map a field the ECS formatter writes, when the Splunk CEF expressions do not
  recover the keys and values that were written, or when the Sentinel parser misses a CEF key.
- **None of it was run against the product.** No Splunk, Elasticsearch, Sentinel workspace or Wazuh
  server was available when this was written. Every file says so at its top: it was written from the
  product's current documentation. Run `BruceEDR.exe --test-outputs`, find the test event in your
  SIEM, and treat the first real detection you see there as the acceptance test.

## The samples

Eight events: the agent starting, a warning, the containment verdict for the same incident, the
response to it, a containment that failed, an analyst action, an agent error and the output test
event. The host is always `WORKSTATION-01`; nothing in them comes from a real machine.

| File | What it is |
|---|---|
| `native.jsonl` | `telemetry.format` `native`: the incident file, and the webhook body |
| `ecs.jsonl` | `ecs`: Elastic Common Schema 8.11 |
| `ocsf.jsonl` | `ocsf`: OCSF 1.1 Detection Finding |
| `cef.log` | `cef`: ArcSight Common Event Format |
| `syslog-native.log`, `syslog-cef.log` | the same events as the syslog output sends them (RFC 5424 header, then the payload) |
| `splunk-hec-native.jsonl`, `splunk-hec-ecs.jsonl`, `splunk-hec-cef.jsonl` | the webhook body with `telemetry.webhook.envelope` `splunk-hec` |

Two things in the samples that are easy to trip over:

- The version in the CEF header and in OCSF `metadata.product.version` is `0.0.0` in the samples.
  That is a placeholder, so the samples do not change with every release: a running agent writes
  the BruceEDR release there (for example `3.7.0`). Do not match on it in a parser.
- In CEF, a backslash inside a value is written `\\` and an equals sign `\=`. A Windows path
  therefore shows doubled backslashes until the receiver removes the escaping.
