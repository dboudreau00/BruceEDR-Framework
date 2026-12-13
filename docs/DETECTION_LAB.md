# Detection lab: replay real Windows telemetry

## Sigma rules

[Sigma](https://github.com/SigmaHQ/sigma) is the open format detection engineers share rules in: one YAML file per
rule, with a log source, named selections and a condition. BruceEDR reads Sigma rules, translates each one into its own
rule model, and runs them beside the JSON rule packs: on live monitoring, in every replay (the desktop app, the
console's `replay`, `--selftest`) and in the reasons under "why it flagged". A rule is translated **exactly or not at
all**: when BruceEDR cannot match precisely what the rule says, the rule is left out and you are told why. It never runs
a cut-down version that fires on more, or on fewer, events than the Sigma rule describes.

### Adding rules

1. Put `.yml` (or `.yaml`) files in `rules\sigma` beside the program, the same place as `rules\detection`. Subfolders
   are read too, so a checkout of a SigmaHQ folder can be dropped in as it is. A file whose name starts with `_` is
   skipped. The folder is `detection.sigmaRulesPath` in `bruce.config.json` (default `rules/sigma`; blank turns Sigma
   rules off; they also go off with `detection.enableRuleEngine`).
2. See what translates before anything runs:

   ```powershell
   BruceEDR.exe --sigma-report "C:\path\to\your\sigma\folder"
   ```

   Every rule is printed as `loaded` (with its BruceEDR id, level, points and ATT&CK techniques) or `left out` with the
   reason. It reads files only and needs no administrator. The exit code is 1 only when a file cannot be read at all
   (not YAML, larger than 256 KB); a rule that does not translate is not an error.
3. Try them against the scenarios: `BruceEDR.exe --selftest --verbose --sigma <folder>` loads them beside the JSON
   packs, prints which were left out, and replays every scenario. A scenario can expect a Sigma rule by its BruceEDR
   id: `rule:sigma-<the rule's id>:pid=4816`.
4. On the installed agent, copy the files into `C:\Program Files\BruceEDR\rules\sigma` (an elevated editor or
   PowerShell) and use `reload` in the console, or restart monitoring in the app. The start-up log says
   `sigma rules: N loaded, M left out`, with one line per rule left out.

**A file a standard user can change is not loaded.** A Sigma rule scores processes, and in enforce mode enough points
contain one, so the agent loads only files that SYSTEM, Administrators and TrustedInstaller alone can change (the check
the safe-process lists use). Under `C:\Program Files\BruceEDR` that is already so. A file in a folder you own is
refused with a warning that names the account that can change it; `--sigma-report` and `--selftest` read such folders
anyway, because they act on nothing.

Each Sigma rule becomes a BruceEDR rule with the id `sigma-<id>` (or `sigma-<file name>` when it has no id). Its
title, description, author, references and false positives are kept, so "why it flagged" shows them. It scores a
process once, however often the process repeats what it describes.

### How a rule becomes a score

| Sigma `level` | Severity | Points |
| --- | --- | --- |
| informational | informational | 5 |
| low | low | 15 |
| medium | medium | 30 |
| high | high | 45 |
| critical | critical | 60 |

The default warn line is 40 and the contain line 70, so one `high` or `critical` Sigma rule warns about a process, and
no single Sigma rule contains one: that takes a second piece of evidence, as it does for the JSON packs. A rule with no
level, or a level Sigma does not define, is left out.

`tags` of the form `attack.t1059` or `attack.t1059.001` become the rule's ATT&CK techniques (`T1059`, `T1059.001`) and
count in the coverage matrix. Other tags (`attack.execution`, `cve.*`) are ignored. When a pack rule and a Sigma rule
read the same event and share a technique, the engine counts that observation once, with the heavier rule: a Sigma copy
of something a pack already scores replaces it rather than doubling it.

### What translates

Log sources (`logsource`): `product: windows` with one of the categories below. A rule with a `service` (security,
sysmon, powershell and so on) or another category is left out.

| Sigma category | BruceEDR signal | What matches |
| --- | --- | --- |
| process_creation | ProcessStart | a process started (not the list of processes already running when monitoring began) |
| file_event | FileCreate | a file was created or overwritten (a plain open of an existing file or folder never matches) |
| file_delete | FileDelete | a file was deleted, or opened to be deleted when closed |
| network_connection | NetworkConnect | an outbound connection this machine opened |
| dns_query | DnsQuery | a process looked up a name |
| image_load | ImageLoad | a process loaded a DLL or other image |
| process_access | ProcessAccess | one process opened a handle to another |
| registry_event | RegistryWrite | any registry change: value set, key created, key or value deleted or renamed |
| registry_set | RegistryWrite | a value was set |
| registry_add | RegistryWrite | a key was created |
| registry_delete | RegistryWrite | a key or value was deleted |

Fields (the Sysmon names the SigmaHQ taxonomy uses):

| Sigma field | Categories | BruceEDR rule field | Notes |
| --- | --- | --- | --- |
| Image | every category except process_access | imagePath | The process that did it. A value that only names the file (`endswith: '\cmd.exe'`) is matched against `processName`, which is the same test and works when only the name is known. |
| SourceImage | process_access | imagePath | As Image. |
| CommandLine | process_creation | commandLine | |
| ParentImage | process_creation | parentName | File-name forms only (`endswith: '\winword.exe'`): rules see the parent by its file name. Any other form is left out. |
| User | every category | user | DOMAIN\user. Replayed Sysmon and Security events carry it; the live monitors do not attribute a user yet. |
| TargetFilename | file_event, file_delete | filePath | |
| DestinationIp | network_connection | remoteAddress | |
| DestinationPort | network_connection | remotePort | |
| Initiated | network_connection | (always 'true') | Every network signal is a connection this machine opened, so `'true'` always holds and `'false'` never does. |
| QueryName | dns_query | domain | |
| ImageLoaded | image_load | filePath | |
| GrantedAccess | process_access | desiredAccess | Exact masks only (`0x1010`, a list of them). |
| TargetObject | registry_* | registryKey | The key and value name, `HKLM\...` or `HKU\<sid>\...`, as Sysmon writes it. |
| EventType | registry_* | detail | SetValue, CreateKey, DeleteKey, DeleteValue, RenameKey, RenameValue. |

Modifiers that translate exactly:

| Modifier | Becomes |
| --- | --- |
| (none) | the whole field equals the value; `*` and `?` are wildcards, `\*` and `\?` a literal star and question mark, `\\` one backslash |
| contains, startswith, endswith | substring, prefix and suffix tests |
| all | every value in the list must match (without it, any one value is enough) |
| re | a .NET regular expression, searched anywhere in the field, case-sensitive as Sigma says; `re\|i`, `re\|m`, `re\|s` set ignore case, multiline and dot-matches-newline |
| cidr | address range membership, IPv4 and IPv6 |
| windash | a `-` or `/` that starts a switch may also be `/`, `-`, an en dash, an em dash or a horizontal bar, as pySigma expands it (at most three in one value) |
| exists | `true`: the field has text; `false`: it has none |
| cased | case-sensitive comparison (matching is case-insensitive otherwise) |

`null` and `''` both mean "the field has no text": BruceEDR's signals do not tell an empty field from a missing one.
Plain matching is case-insensitive, as Sigma's is.

Conditions: `and`, `or`, `not`, parentheses, `1 of` and `all of` a search identifier or a pattern of them
(`selection_*`), `1 of them` and `all of them` (identifiers starting with `_` are not part of "them"), and a list of
conditions (any one of them). A selection that is a list of maps is any one of the maps. BruceEDR's rule model is an OR
of clauses, each "all of these and none of those", so a condition is rewritten into that form; `not` over a selection
with several fields becomes several clauses. A rule that would need more than 256 clauses is left out (split it, or
write its filters as single-field lists).

### What is left out, and why

| Sigma rule uses | Why BruceEDR leaves it out |
| --- | --- |
| A field not in the table above (OriginalFileName, Hashes, ParentCommandLine, IntegrityLevel, CurrentDirectory, TargetImage, CallTrace, Details, DestinationHostname, QueryResults, Signed, and the rest) | The signal has nothing to compare it with. Dropping the test would fire on events the rule excludes; dropping the branch, on fewer. The report names the field and why. |
| base64, base64offset, utf16le, utf16be, utf16, wide | They match encoded bytes or encodings of the value, which are not translated. |
| gt, gte, lt, lte, neq, the date modifiers, expand, fieldref | Not translated (expand needs a processing pipeline; fieldref compares two fields of one event). |
| A keyword search (a list of plain strings, or `'\|contains': ...` with no field) | BruceEDR's signals have no raw event text to search. |
| `\| count() by ...`, `near`, `timeframe`, correlation rules | They count or order several events; BruceEDR's rules look at one event at a time. |
| `x of` with a number other than 1 | Only `1 of` and `all of` translate. |
| `action: global` rule collections, Sigma filters (meta rules) | Write the rule out in full in one document. |
| `status: deprecated` or `unsupported` | Its authors say it should not be used. |
| A logsource with a `service`, another category, or a product other than windows | BruceEDR has no signal for it. |
| A rule whose translation fails BruceEDR's own rule checks | For example a regular expression that matches any text. The engine's message is the reason. |

### Live monitoring and replay are not the same data

A rule that translates exactly can still see less on a live machine than Sysmon would record:

- The kernel's process-start event names only the program file, not its folder. `Image|endswith: '\x.exe'` works on
  the name; `Image|contains: '\Temp\'` on a process start fires only when the full path is known (the WMI source, a
  replay). For other kinds the image comes from the process's record, which gains the full path at its first image load.
- The registry monitor reports only autostart and defence-evasion keys, and kernel registry names are sometimes partial.
  It does not report renames; replayed Sysmon events 14 do.
- The process-access monitor reports only sensitive rights (memory read or write, thread creation, terminate).
- `User` is carried by replayed events, not by the live monitors.

### What was tested

The xUnit suite translates each modifier and condition form above, checks the field table of every category, the level
and tag mapping and every reason a rule is left out, runs the translated rules through the real rule engine and the
real detection engine on synthetic signals, replays the shipped infostealer scenario with two Sigma rules expected to
fire (and fails it without them), checks the folder trust check with a fake and with the real permissions of a folder in
the user's Temp, and checks that the three example rules in `rules\sigma` load, fire on what they describe, and fire on
no shipped scenario. The examples are the project's own, written for BruceEDR; no SigmaHQ rule is shipped. Running a
large SigmaHQ checkout on a live machine has not been measured; `--sigma-report` on it first says how much would load.
