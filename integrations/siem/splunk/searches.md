# Splunk searches for BruceEDR

Starting points, written from the Splunk documentation and not run against a live Splunk. Add
`index=<your index>` in front of each. The field names are the ones in
[the generated samples](../samples/).

## Native format

Source type `bruceedr:native` (`telemetry.format` is `native`). Lists arrive as multivalue fields
named with `{}`.

Did the output test arrive?

```spl
sourcetype=bruceedr:native "bruce-output-test-"
| table _time host Trigger IncidentId Message
```

Programs BruceEDR decided to contain, newest first:

```spl
sourcetype=bruceedr:native Level=QUARANTINE
| table _time host Process Pid User Score Trigger IncidentId Sha256
| sort - _time
```

Everything about one incident, in order:

```spl
sourcetype=bruceedr:native IncidentId="BR-20260309-00001-6184"
| sort _time
| table _time Level Category Trigger Message Score
```

A verdict whose containment did not hold:

```spl
sourcetype=bruceedr:native Level=ACTION Trigger="Process not contained"
| table _time host Process Pid IncidentId Message
```

Which ATT&CK techniques are seen most:

```spl
sourcetype=bruceedr:native (Level=WARN OR Level=QUARANTINE) Category=detection
| stats dc(IncidentId) AS incidents BY Techniques{}
| sort - incidents
```

Which rules fire most, to find a noisy one:

```spl
sourcetype=bruceedr:native Category=detection
| stats count BY RuleIds{}
| sort - count
```

The agent reporting a problem of its own (a monitor that stopped, an output that fails):

```spl
sourcetype=bruceedr:native Level=ERROR Category=system
| table _time host Message
```

A machine whose agent has gone quiet:

```spl
| tstats latest(_time) AS last WHERE sourcetype=bruceedr:* BY host
| where last < relative_time(now(), "-15m")
| convert ctime(last)
```

## ECS format

Source type `bruceedr:ecs` (`telemetry.format` is `ecs`).

```spl
sourcetype=bruceedr:ecs event.kind=alert bruceedr.level=QUARANTINE
| table _time host.name process.name process.pid user.name event.risk_score bruceedr.trigger labels.incident_id
```

```spl
sourcetype=bruceedr:ecs event.kind=alert
| stats dc(labels.incident_id) AS incidents BY threat.technique.id{}
| sort - incidents
```
