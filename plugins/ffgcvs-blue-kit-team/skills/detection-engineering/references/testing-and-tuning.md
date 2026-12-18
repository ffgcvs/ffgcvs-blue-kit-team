# Testing, tuning and packaging

## Test events

Write synthetic events in the platform's schema. One true positive and one near-miss true negative
at minimum. Use clearly inert content: the "encoded command" in a test event should decode to
something like `Write-Output "detection-test"`.

Generate the base64 for a harmless PowerShell test command (UTF-16LE, as `-EncodedCommand` expects):

```bash
python3 -c 'import base64; print(base64.b64encode("Write-Output \"detection-test\"".encode("utf-16le")).decode())'
```

Example (Sysmon-style JSON, Sigma generic fields):

```json
{"positive": {
   "EventID": 1, "Image": "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
   "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
   "CommandLine": "pwsh.exe -NoProfile -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAGQAZQB0AGUAYwB0AGkAbwBuAC0AdABlAHMAdAAiAA==",
   "User": "LAB\\tester"},
 "negative": {
   "EventID": 1, "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
   "ParentImage": "C:\\Windows\\explorer.exe",
   "CommandLine": "powershell.exe -ExecutionPolicy Bypass -File C:\\Scripts\\inventory.ps1",
   "User": "LAB\\admin"}}
```

## Generating real telemetry in a lab

- Use the user's lab or test endpoint, never production endpoints, unless their change process
  approves it.
- Atomic Red Team: reference the technique and test number (for example "T1059.001, the
  encoded-command test") and let the user run it in the lab with the Atomic Red Team execution
  framework. Have the user review the test's content first, because some tests pull in extra
  tooling.
- Alternatively, reproduce the observable directly with inert content (Office → PowerShell can be
  simulated by a lab macro that runs the harmless encoded test command above).

## Backtesting

Before enabling alerting, run the hunting version over 14-30 days:

| Hits / day | Action |
|---|---|
| 0 | Confirm telemetry exists (query the table for the parent/child without the command-line filter) |
| 1-5 | Review each; enable with severity from the Sigma `level` |
| 5-50 | Tune with narrow exclusions; consider lowering severity or making it a hunting query |
| > 50 | Rework the logic; too broad for alerting |

## Tuning rules

- Exclude by the narrowest stable attribute: exact command line, parent + child + signer,
  specific service account on named hosts.
- Never exclude by hostname alone, user alone, or a whole directory without writing down the blind
  spot.
- Put exclusions in the Sigma `filter_*` selections so every platform inherits them.
- Every exclusion gets a comment: who asked, why, date, review date.

## Detection-as-code package

```
detections/
└── 2026-12-office-encoded-powershell/
    ├── rule.yml              # Sigma: source of truth
    ├── defender_xdr.kql
    ├── sentinel.kql          # TimeGenerated + entity mapping notes
    ├── splunk.spl
    ├── splunk_tstats.spl     # optional accelerated variant
    ├── secops.yaral          # YARA-L 2.0 rule
    ├── secops_udm.txt        # UDM search for hunting
    ├── elastic.esql
    ├── elastic.eql
    ├── yara/                 # file rules, if any
    ├── tests/
    │   ├── positive.json
    │   └── negative.json
    └── README.md
```

README contents:

```markdown
# <Detection title>
- **What**: <behaviour in one sentence>
- **ATT&CK**: <technique IDs and names>
- **Data sources**: <per platform table/index>
- **Severity**: <level> | **Status**: experimental/test/stable
- **Owner**: <name> | **Created**: <date> | **Last tuned**: <date>

## Triage steps (for the analyst)
1. Decode the command line (base64 → UTF-16LE) and read what it does.
2. Check the parent document: name, source (email/download), sender.
3. Look for child processes and network connections from the PowerShell process within 5 minutes.
4. If malicious: isolate host, collect the document, hand the sample to malware analysis.

## Known false positives
- <list with exclusion references>

## Tests
- positive.json must match, negative.json must not.

## Changelog
- <date>: created
```
