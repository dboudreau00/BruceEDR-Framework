# Kibana queries for BruceEDR (KQL)

For a data view over `logs-bruceedr.detection-*`. Written from the Elastic documentation, not run
against a live cluster.

Did the output test arrive?

```text
labels.incident_id : bruce-output-test-*
```

Programs BruceEDR decided to contain:

```text
event.kind : "alert" and bruceedr.level : "QUARANTINE"
```

Everything about one incident:

```text
labels.incident_id : "BR-20260309-00001-6184"
```

A verdict whose containment did not hold:

```text
bruceedr.level : "ACTION" and bruceedr.trigger : "Process not contained"
```

Credential access techniques:

```text
threat.technique.id : T1555* or threat.technique.id : T1003*
```

The agent reporting a problem of its own:

```text
bruceedr.level : "ERROR" and bruceedr.category : "system"
```
