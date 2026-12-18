# Platform translation

## Converter commands (sigma-cli + pySigma backends)

Install sigma-cli and the backends for your platforms (Kusto, SecOps, Splunk, Elasticsearch) by
following the sigma-cli documentation at https://github.com/SigmaHQ/sigma-cli. Then check what is
available with:

```bash
sigma list targets ; sigma list pipelines
```

| Platform | Command | Notes |
|---|---|---|
| Defender XDR advanced hunting (and Sentinel with the Defender XDR connector) | `sigma convert -t kusto -p microsoft_xdr rule.yml` | Emits `DeviceProcessEvents` etc. |
| Sentinel ASIM | `sigma convert -t kusto -p sentinel_asim rule.yml` | Emits `imProcessCreate` etc. |
| Sentinel / Azure Monitor native tables | `sigma convert -t kusto -p azure_monitor rule.yml` | `SecurityEvent` etc. |
| Splunk (Sysmon / Windows TA field names) | `sigma convert -t splunk -p splunk_windows rule.yml` | Add `index`/`source` yourself |
| Splunk CIM data models | `sigma convert -t splunk -p splunk_cim rule.yml` | Pair with `tstats` |
| Google SecOps UDM search | `sigma convert -t secops -p secops_udm rule.yml` | |
| Google SecOps YARA-L 2.0 rule | `sigma convert -t secops -p secops_udm -f yara_l rule.yml` | Review the section names: the rule must use `condition:`; some converter versions emit `conditions:` |
| Elastic ES\|QL | `sigma convert -t esql -p ecs_windows rule.yml` | Emits `from *`; narrow the index |
| Elastic EQL | `sigma convert -t eql -p ecs_windows rule.yml` | Use `ecs_windows_elastic_defend` for Elastic Defend data |

Backends pin different pySigma major versions. If pip reports conflicts, keep one virtualenv per
backend group (for example Kusto + SecOps in one, Splunk + Elasticsearch in another).

Converter output is a starting point. Always tune it (see the worked example).

## Field mapping: process creation

| Concept | Sigma | Defender XDR `DeviceProcessEvents` | Sentinel ASIM `imProcessCreate` | Sentinel `SecurityEvent` 4688 | Splunk Sysmon EventCode=1 | Splunk CIM `Endpoint.Processes` | Elastic ECS | Google SecOps UDM (`PROCESS_LAUNCH`) |
|---|---|---|---|---|---|---|---|---|
| Process path | Image | FolderPath (name: FileName) | TargetProcessName | NewProcessName | Image | process_path (name: process_name) | process.executable (name: process.name) | target.process.file.full_path |
| Command line | CommandLine | ProcessCommandLine | TargetProcessCommandLine | CommandLine | CommandLine | process | process.command_line | target.process.command_line |
| Parent path | ParentImage | InitiatingProcessFolderPath (name: InitiatingProcessFileName) | ParentProcessName / ActingProcessName | ParentProcessName | ParentImage | parent_process_path (name: parent_process_name) | process.parent.executable (name: process.parent.name) | principal.process.file.full_path |
| Parent command line | ParentCommandLine | InitiatingProcessCommandLine | ActingProcessCommandLine | n/a | ParentCommandLine | parent_process | process.parent.command_line | principal.process.command_line |
| User | User | AccountName | TargetUsername / ActorUsername | SubjectUserName | User | user | user.name | principal.user.userid |
| Original file name | OriginalFileName | ProcessVersionInfoOriginalFileName | TargetProcessFileOriginalName | n/a | OriginalFileName | original_file_name | process.pe.original_file_name | target.process.file.pe_file.original_filename (check) |
| SHA-256 | Hashes | SHA256 | TargetProcessSHA256 | n/a | Hashes / SHA256 | process_hash | process.hash.sha256 | target.process.file.sha256 |
| Host | (implicit) | DeviceName | DvcHostname | Computer | host / Computer | dest | host.name | principal.hostname |

## Field mapping: other common categories

| Category | Defender XDR | Splunk Sysmon | Elastic ECS | Google SecOps UDM |
|---|---|---|---|---|
| Network connection | `DeviceNetworkEvents`: RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName | EventCode=3: DestinationIp, DestinationPort, DestinationHostname, Image | event.category:network; destination.ip, destination.port, destination.domain, process.executable | `NETWORK_CONNECTION`: target.ip, target.port, target.hostname, principal.process.file.full_path |
| File creation | `DeviceFileEvents` (ActionType "FileCreated"): FolderPath, FileName, SHA256, InitiatingProcessFileName | EventCode=11: TargetFilename, Image | event.category:file, event.type:creation; file.path, file.name, process.executable | `FILE_CREATION`: target.file.full_path, principal.process.file.full_path |
| Registry set | `DeviceRegistryEvents` (ActionType "RegistryValueSet"): RegistryKey, RegistryValueName, RegistryValueData | EventCode=13: TargetObject, Details, Image | event.category:registry; registry.path, registry.value, registry.data.strings | `REGISTRY_MODIFICATION`: target.registry.registry_key, .registry_value_name, .registry_value_data |
| DNS query | Limited endpoint DNS; check `DeviceEvents \| distinct ActionType` or use DNS server logs (`DnsEvents`, ASIM `imDns`: DnsQuery) | EventCode=22: QueryName, Image | dns.question.name | `NETWORK_DNS`: network.dns.questions.name |
| Image/DLL load | `DeviceImageLoadEvents`: FolderPath, FileName, InitiatingProcessFileName | EventCode=7: ImageLoaded, Image | event.category:library; dll.path | `PROCESS_MODULE_LOAD`: target.process.file.full_path |

Splunk Windows TA 4688 fields are `New_Process_Name`, `Process_Command_Line`, `Creator_Process_Name`.
If unsure a field exists, check the schema first: KQL `DeviceProcessEvents | getschema`, Splunk
`... | fieldsummary`, ES|QL `FROM <index> | LIMIT 1`, SecOps UDM field explorer.

## Operators

| Concept | KQL | SPL | YARA-L 2.0 | ES\|QL | EQL |
|---|---|---|---|---|---|
| Equals, case-insensitive | `f =~ "v"` | `f="v"` (search is case-insensitive) | `$e.f = "v" nocase` | `TO_LOWER(f) == "v"` | `f : "v"` |
| Contains | `f contains "v"`; faster whole-term `f has "v"` | `f="*v*"` | `$e.f = /v/ nocase` | `TO_LOWER(f) LIKE "*v*"` | `f : "*v*"` |
| Ends with | `f endswith "v"` | `f="*v"` | `$e.f = /v$/ nocase` | `ENDS_WITH(TO_LOWER(f), "v")` | `f : "*v"` |
| Any of list | `f in~ ("a","b")`, `f has_any ("a","b")` | `f IN ("a","b")` | `$e.f = /^(a\|b)$/ nocase` | `TO_LOWER(f) IN ("a","b")` | `f : ("a","b")` |
| Regex | `f matches regex @"(?i)..."` (RE2) | `\| regex f="(?i)..."` (PCRE) | `re.regex($e.f, `(?i)...`)` (RE2) | `f RLIKE "..."` (Lucene-style; check shorthand classes like `\s` in your version, `LIKE` is safer) | `f regex~ "..."` |
| Time window | `where Timestamp > ago(1d)` | `earliest=-24h` | Rule run frequency + `match: ... over 10m` | `WHERE @timestamp > NOW() - 1 day` | Rule schedule / query filter |
| Aggregate | `summarize count() by X` | `stats count by X` | `match:` + `outcome:` aggregations | `STATS c = COUNT(*) BY X` | `sequence by X [...] [...]` |

Escaping backslashes in paths: Sigma YAML `'\winword.exe'` → KQL `"\\winword.exe"` or `@"\winword.exe"`
→ SPL `"*\\winword.exe"` → ES|QL / EQL `"\\winword.exe"` → YARA-L regex `/\\winword\.exe/`.
Matching on the file-name field (`FileName`, `process.name`, `process_name`) avoids most escaping.

## Worked example: encoded PowerShell from Office

Sigma source: see `sigma-guide.md`. Raw converter output (abridged):

```text
# kusto / microsoft_xdr
DeviceProcessEvents
| where (InitiatingProcessFolderPath endswith "\\winword.exe" or ...) and (FolderPath endswith "\\powershell.exe" or ...)
  and (ProcessCommandLine contains " -e " or ProcessCommandLine contains " /e " or ...)

# splunk / splunk_windows
(ParentImage IN ("*\\winword.exe", ...)) (Image IN ("*\\powershell.exe", "*\\pwsh.exe")) (CommandLine IN ("* -e *", ...))

# secops / secops_udm (UDM search)
(metadata.event_type = "PROCESS_LAUNCH") AND (principal.process.file.full_path = /\\winword\.exe|.../ nocase AND ...)

# esql / ecs_windows
from * metadata _id, _index, _version | where (ends_with(to_lower(`process.parent.executable`), "\\winword.exe") or ...)
```

### Tuned: Defender XDR / Sentinel (KQL)

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine matches regex @"(?i)\s[-/\x{2013}\x{2014}]e(c|n\w*)?\s"
| project Timestamp, DeviceId, DeviceName, ReportId, AccountName,
          InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```

Defender XDR custom detection rules need `Timestamp`, `DeviceId` and `ReportId` in the results.
In a Sentinel scheduled analytics rule, use `TimeGenerated`, set entity mappings (Host →
DeviceName, Account → AccountName, Process → ProcessCommandLine) and let the rule's lookback
replace the `ago()` filter.

### Tuned: Splunk

```spl
index=<sysmon_index> source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
    ParentImage IN ("*\\winword.exe", "*\\excel.exe", "*\\powerpnt.exe", "*\\outlook.exe")
    Image IN ("*\\powershell.exe", "*\\pwsh.exe")
| regex CommandLine="(?i)\s[-/]e(c|n\w*)?\s"
| table _time host User ParentImage ParentCommandLine Image CommandLine
```

(To also catch Unicode dashes in Splunk, add an `OR` on `CommandLine="* –e*"` style wildcards; PCRE
code points above `\xff` need UTF mode, which Splunk's `regex` may not enable.)

Accelerated CIM version (faster at scale):

```spl
| tstats summariesonly=true count min(_time) as firstTime max(_time) as lastTime
    from datamodel=Endpoint.Processes
    where Processes.parent_process_name IN ("winword.exe","excel.exe","powerpnt.exe","outlook.exe")
          Processes.process_name IN ("powershell.exe","pwsh.exe")
    by Processes.dest Processes.user Processes.parent_process_name Processes.process
| rename Processes.* as *
| regex process="(?i)\s[-/]e(c|n\w*)?\s"
```

### Tuned: Google SecOps

UDM search (hunting):

```text
metadata.event_type = "PROCESS_LAUNCH"
AND principal.process.file.full_path = /\\(winword|excel|powerpnt|outlook)\.exe$/ nocase
AND target.process.file.full_path = /\\(powershell|pwsh)\.exe$/ nocase
AND target.process.command_line = /\s[-\/]e(c|n\w*)?\s/ nocase
```

YARA-L 2.0 rule (alerting, deduplicated per host over 10 minutes):

```yaral
rule office_spawns_encoded_powershell {
  meta:
    author = "ffgcvs-blue-kit-team"
    description = "Office application launches PowerShell with an encoded command"
    mitre_attack_tactic = "Execution"
    mitre_attack_technique = "T1059.001"
    severity = "High"

  events:
    $p.metadata.event_type = "PROCESS_LAUNCH"
    re.regex($p.principal.process.file.full_path, `(?i)\\(winword|excel|powerpnt|outlook)\.exe$`)
    re.regex($p.target.process.file.full_path, `(?i)\\(powershell|pwsh)\.exe$`)
    re.regex($p.target.process.command_line, `(?i)\s[-/]e(c|n\w*)?\s`)
    $host = $p.principal.hostname

  match:
    $host over 10m

  outcome:
    $risk_score = max(80)
    $command_lines = array_distinct($p.target.process.command_line)
    $users = array_distinct($p.principal.user.userid)

  condition:
    $p
}
```

### Tuned: Elastic

ES|QL:

```esql
FROM logs-endpoint.events.process-*
| WHERE event.type == "start"
    AND TO_LOWER(process.parent.name) IN ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
    AND TO_LOWER(process.name) IN ("powershell.exe", "pwsh.exe")
    AND (TO_LOWER(process.command_line) LIKE "* -e *" OR TO_LOWER(process.command_line) LIKE "* -ec *"
         OR TO_LOWER(process.command_line) LIKE "* -en*" OR TO_LOWER(process.command_line) LIKE "* /e *"
         OR TO_LOWER(process.command_line) LIKE "* /ec *" OR TO_LOWER(process.command_line) LIKE "* /en*")
| KEEP @timestamp, host.name, user.name, process.parent.name, process.name, process.command_line
```

EQL (Elastic detection rule of type EQL):

```eql
process where event.type == "start" and
  process.parent.name : ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe") and
  process.name : ("powershell.exe", "pwsh.exe") and
  process.command_line : ("* -e *", "* -ec *", "* -en*", "* /e *", "* /ec *", "* /en*")
```

Note: in Elastic, "KQL" means Kibana Query Language, not Kusto. Use EQL or ES|QL for detection
logic that needs this precision.
