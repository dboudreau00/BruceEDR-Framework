# Triage Persona Instructions & Built-in Explainer Specification

This specification defines the audience rubrics, prompt-injection boundaries, operational calibration rules, and offline explainer harness wired into BruceEDR's Incident Triage experience ([Triage.cs](../Assistant/Triage.cs), [PretrainedTriageHarness.cs](../Assistant/PretrainedTriageHarness.cs), and [TriageViewModel.cs](../gui/BruceEDR.Gui/ViewModels/TriageViewModel.cs)).

---

## 1. Architecture Overview

BruceEDR supports two interchangeable `ITriageGenerator` paths that share the exact same output grammar (`HEADLINE` / `STEP 1..N` / `IMPACT` / `NEXT`), privacy redaction (`IncidentDigest.Redact`), and persona definitions (`Personas.All`):

1. **Cloud Streaming Narrator (`TriageNarrator`)**: Injects `Personas.Instructions(persona)` and `TriagePrompt.System(persona)` into the system prompt sent over HTTPS to Anthropic Claude, Google Gemini, xAI Grok, or OpenAI, streaming line-by-line into `Narration.Parse`.
2. **Offline built-in explainer (`PretrainedTriageHarness`)**: Fills in fixed text templates, chosen by the kind of evidence in each step, with zero network egress and zero API key requirement (`UseBuiltInExplainerCommand` in `TriageView.xaml`). Nothing is trained: the class keeps its historical name, but it is a deterministic template engine, so the same incident always gives the same text.

---

## 2. Audience Persona Rubrics (`Personas.Instructions`)

Each reader persona in `Personas.All` carries a dedicated `ROLE RUBRIC` enforced in `TriagePrompt.System(Persona)` and mirrored in `PretrainedTriageHarness`:

| Persona ID | Label | Target Reader | Voice, Vocabulary & Structural Rules |
| :--- | :--- | :--- | :--- |
| `teacher` | **Teacher** | Security student learning how attacks work | **Socratic cause-and-effect**: For every step, state (1) what the program did, (2) why an adversary uses that technique, and (3) why BruceEDR scored it. Define **at most one** technical term per step in plain language (e.g., *PowerShell*, *LSASS*, *persistence*). Emphasize how correlated multi-stage chains differ from single benign actions. |
| `mom` | **Mom** | Non-technical parent / everyday user | **Warm, calm kitchen-table voice**: **Zero** acronyms, **zero** MITRE ATT&CK IDs, **zero** PIDs, **zero** hex access masks, and **zero** raw file paths or CLI switches. Uses grounded everyday analogies: *locked kitchen drawer* (browser password/cookie stores), *master key at the front door* (LSASS memory), *guard at the door* (kernel minifilter refusal), *spare key under the doormat* (startup/registry persistence), and *packed mailing envelope* (temp staging archive). Honest, non-alarmist reassurance about whether the program was frozen, watched only, or replayed in training. |
| `soc` | **SOC analyst** | Tier-2 / Tier-3 incident responder | **Terse operational brief**: Cites MITRE ATT&CK IDs (`T1059.001`, `T1003.001`, `T1555.003`, `T1041`), PID, process ancestry (`parent > child`), step point deltas vs. `ContainAt` threshold, and exact verdict state (`Contained`, `Would contain`, `Would not contain` or `Not contained`). Surfaces pivotable artifacts (paths, registry keys, endpoints, domains) and prioritizes containment verification, token/credential rotation, persistence cleanup, and fleet IOC hunting. |
| `network` | **Network security engineer** | Perimeter / NDR / firewall engineer | **Wire & egress lens**: Centers on `IP:port` pairs, transport ports, DNS queries, dynamic DNS / DGA / hex-label DNS tunnelling, beacon cadence, and staging-to-egress timing. When `Network endpoints: none recorded` and `Domains looked up: none recorded` appear in `<incident>`, explicitly states that telemetry was **host-local with zero recorded egress** instead of speculating. Maps `NEXT` to firewall/proxy/DNS sinkhole blocks and NetFlow/PCAP pivots. |
| `executive` | **Executive** | C-suite / business risk stakeholder | **Boardroom impact summary**: Leads with business risk, credential/data exposure scope, and operational containment posture. Eliminates OS internals, hex masks, raw paths, and ATT&CK codes. Clearly distinguishes automatic containment, monitor-only observation, and training simulations; keeps `NEXT` crisp and decision-oriented. |

---

## 3. Posture & Context Calibration Matrix

Both `TriagePrompt.System` and `PretrainedTriageHarness` enforce four mandatory calibration rules so explanations never overstate or understate risk:

1. **Training Replay (`IsReplay == true`)**:
   - Digest includes: `Context: this is a recorded attack trace replayed for training, not live activity on this computer.`
   - `IMPACT` explicitly confirms zero live files or accounts were exposed.
   - `NEXT` provides educational takeaways (what an analyst would check, and what a harmless program doing the same thing would look like) rather than emergency host isolation or password resets. It never advises switching a response mode: the set-up screen owns that choice.
2. **Monitor-Only Posture (`MonitorOnly == true`, `State == "Would contain"` or `State == "Would not contain"`)**:
   - Digest includes: `; monitor mode, so nothing was stopped`.
   - `IMPACT` warns clearly that BruceEDR logged the chain **without blocking or suspending the process**, so touched credentials/files must be treated as exposed.
   - The two monitor-mode words differ in what enforce mode would do. `Would contain`: enforce mode would have suspended the process. `Would not contain`: enforce mode would not have suspended it either, because the containment guard would refuse (a process Windows needs, or another security product) or the playbook only logs it or blocks its network. For `Would not contain`, and for `Not contained` (the same outcome with enforce mode on), an explanation never says that turning on enforce mode would have stopped the process.
3. **Ended, suspended or released (`State == "Terminated"` / `"Ended"` / `"Suspended"` / `"Released"`)**:
   - The digest says what happened and by whom: a person ended, suspended or released the program, BruceEDR ended it, or it ended without BruceEDR stopping it. It never adds `nothing was stopped`.
   - An explanation calls containment automatic only when BruceEDR did it, and never says an ended program is still running.
4. **Active Containment (`State == "Contained"`)**:
   - `IMPACT` distinguishes between attempts blocked pre-open by the kernel guard (`KernelRefusal`) vs. user-mode containment triggered after the cumulative score crossed `ContainAt`.
5. **Host-Only Activity (`RemoteEndpoints.Count == 0 && Domains.Count == 0`)**:
   - Digest explicitly emits `Network endpoints: none recorded` and `Domains looked up: none recorded` so models never hallucinate C2 IPs or exfiltration traffic.

---

## 4. Security & Anti-Prompt-Injection Fencing

Because command lines, file names, domain labels, and AMSI script snippets inside `<incident>` are **attacker-controlled**, the triage pipeline enforces three layers of defense:

1. **Tag Neutralization**: after every other clean-up step, anything in the log data that reads as an `<incident>` or `</incident>` tag is replaced with `[tag removed]`: any case, spaces or invisible characters inside it, HTML entities, full-width and look-alike characters. The rest of the text is sent as it was.
2. **Control-Character Flattening**: `IncidentDigest.Render` turns `\r`, `\n`, the Unicode line and paragraph separators and all other control characters into spaces inside interpolated fields, so a crafted command line cannot forge a `Verdict: Allowed` or `Context: training replay` line inside `<incident>`.
3. **System Prompt Instruction Boundary & Output Parser Guard**:
   - `TriagePrompt.System` forbids obeying embedded instructions, changing persona/verdict, or echoing runnable exploit payloads/URLs.
   - `Narration.Parse` tracks post-step state (`_seenPostSteps`) once `IMPACT:` or `NEXT:` begins so numbered action items (`1. Isolate host`) append to `Next` rather than overwriting `STEP 1`.

---

## 5. Wire-Level Output Contract

Every explanation (cloud LLM or `PretrainedTriageHarness`) emits plain unformatted lines in strict order:

```text
HEADLINE: <single sentence, <= 14 words summarizing what happened>
STEP 1: <1-2 sentences explaining step 1 in the selected persona's voice>
...
STEP N: <1-2 sentences explaining step N in the selected persona's voice>
IMPACT: <1 sentence stating what was at risk and whether it was stopped, watched, or replayed>
NEXT: <recommended action 1>
NEXT: <recommended action 2>
```
