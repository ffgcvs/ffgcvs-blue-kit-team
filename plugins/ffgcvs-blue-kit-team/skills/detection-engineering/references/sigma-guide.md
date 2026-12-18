# Sigma authoring guide

## Template

```yaml
title: <Behaviour in plain words, title case, under 80 chars>
id: <uuid4: python3 -c "import uuid; print(uuid.uuid4())">
status: experimental            # experimental → test → stable as it proves itself
description: <What it detects and why it matters, 1-2 sentences.>
references:
  - https://attack.mitre.org/techniques/TXXXX/XXX/
  - <threat report or internal case>
author: <your name>
date: YYYY-MM-DD
modified: YYYY-MM-DD            # add on every change
tags:
  - attack.<tactic-name>         # e.g. attack.execution, attack.defense-evasion
  - attack.tXXXX.XXX             # technique / sub-technique, lowercase
logsource:
  product: windows               # windows | linux | macos | aws | azure | gcp | okta | m365 ...
  category: process_creation     # or service: security | sysmon | powershell | cloudtrail ...
detection:
  selection_parent:
    ParentImage|endswith:
      - '\winword.exe'
  selection_child:
    Image|endswith: '\powershell.exe'
  filter_main_known_good:
    CommandLine|contains: 'KnownAddinName'
  condition: all of selection_* and not 1 of filter_*
fields:                          # optional: fields the analyst should see
  - CommandLine
  - ParentCommandLine
falsepositives:
  - <Who does this legitimately; be specific>
level: high                      # informational | low | medium | high | critical
```

## Worked example (validated with pySigma backends)

```yaml
title: Encoded PowerShell Launched by Office Application
id: 4f0b6a3e-9c1d-4e7a-8b2f-1a2b3c4d5e6f
status: experimental
description: Detects Microsoft Office applications spawning PowerShell with an encoded command, a common macro-based initial access pattern.
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: ffgcvs-blue-kit-team
date: 2026-12-18
tags:
  - attack.execution
  - attack.t1059.001
  - attack.initial-access
  - attack.t1566.001
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
      - '\powerpnt.exe'
      - '\outlook.exe'
  selection_child:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_cli:
    CommandLine|windash|contains:
      - ' -e '
      - ' -ec '
      - ' -en'
  condition: all of selection_*
falsepositives:
  - Legitimate Office add-ins that launch encoded PowerShell (rare; allowlist by exact command line)
level: high
```

`windash` expands `-` to `/` and the Unicode dashes attackers use to evade naive matching.
`' -en'` deliberately matches every abbreviation of `-EncodedCommand` (`-enc`, `-encod`, …).

## Common log source categories and generic fields

| Category | Key generic fields |
|---|---|
| `process_creation` | Image, OriginalFileName, CommandLine, ParentImage, ParentCommandLine, User, IntegrityLevel, Hashes, CurrentDirectory |
| `network_connection` | Image, DestinationIp, DestinationPort, DestinationHostname, SourceIp, Initiated, Protocol |
| `file_event` | Image, TargetFilename |
| `registry_set` / `registry_event` | Image, TargetObject, Details, EventType |
| `dns_query` | Image, QueryName, QueryResults |
| `image_load` | Image, ImageLoaded, Signed, Signature |
| `ps_script` (service: powershell) | ScriptBlockText |
| `process_access` | SourceImage, TargetImage, GrantedAccess, CallTrace |

Cloud and identity rules use `service` (`cloudtrail`, `azure.activitylogs`, `gcp.audit`, `okta`,
`m365`) with the provider's native field names (`eventName`, `operationName`, …).

## Modifiers cheat sheet

| Modifier | Meaning |
|---|---|
| `contains`, `startswith`, `endswith` | Substring/prefix/suffix (case-insensitive by default) |
| `all` | All listed values must match (default for a list is any) |
| `re` | Regular expression (keep simple; backends differ) |
| `windash` | Expand `-` to `/` and Unicode dashes |
| `cidr` | IP in CIDR range |
| `base64`, `base64offset` | Match a value appearing base64-encoded (offset variant covers all 3 alignments) |
| `wide` / `utf16le` | Encode value as UTF-16LE before base64 (combine: `wide\|base64offset\|contains`) |
| `exists` | Field present / absent (`Field\|exists: true`) |
| `fieldref` | Compare one field to another |
| `gt`, `gte`, `lt`, `lte` | Numeric comparisons |

## Conditions

- `selection and not filter`
- `1 of selection_*`, `all of selection_*`, `not 1 of filter_*`
- Parentheses for grouping. Keep conditions shallow; split into separate rules if it grows.

## Correlation (Sigma correlation rules)

For counts and sequences, Sigma has correlation rules (`type: event_count`, `value_count`,
`temporal`, `temporal_ordered`) referencing base rules by name, with `group-by` and `timespan`.
Backend support varies by backend and version; convert a test correlation first and check the
output before relying on it. Otherwise fall back to a native correlation (KQL `summarize` / `join`, SPL `stats`
/ `transaction`, YARA-L `match` with multiple events, EQL `sequence`).

## Linting

- `sigma check rule.yml` validates structure and ATT&CK tags (it downloads ATT&CK data, so it
  needs internet access).
- Offline: `python3 -c "from sigma.collection import SigmaCollection; SigmaCollection.from_yaml(open('rule.yml').read())"`
  raises on structural errors.
