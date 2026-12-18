---
name: detection-engineering
description: >
  This skill should be used when the user asks to "write a detection", "create a Sigma rule",
  "write a YARA rule", "convert this to KQL/SPL/YARA-L/ES|QL/EQL", "detect this technique",
  "build an analytics rule for Sentinel", "Defender advanced hunting query", "Splunk search for",
  "Google SecOps / Chronicle rule", "Elastic detection rule", "hunt for", "tune this noisy rule",
  "map our coverage to ATT&CK", or wants to turn a malware report, IOC list, incident finding or
  vulnerability into detections for systems they defend.
metadata:
  version: "0.1.0"
---

# Detection engineering

Turn a behaviour into tested, tuned detections. Sigma is the source of truth; platform versions
for Microsoft Sentinel / Defender XDR (KQL), Splunk (SPL), Google SecOps (YARA-L 2.0 and UDM
search) and Elastic (ES|QL / EQL) are generated from it and then hand-tuned. YARA covers files.

## 0. Confirm scope (one line)

Record which environment the detection is for (the user's estate or a named part of it) and which
platforms are in play. Ask only if it changes the output, for example which of the four platforms to
target if the user did not say; default to all four.

## 1. Define the detection

Write a short spec before any rule. Extract it from the input (malware report "Detection
opportunities", vuln triage hand-off, incident notes, ATT&CK technique, threat report) or ask:

- **Behaviour** in one sentence: what the adversary does, observably.
- **ATT&CK technique(s)**: ID and name; tactic.
- **Telemetry**: the log source that sees it (process creation, network connection, file event,
  registry, DNS, authentication, cloud audit, proxy, email) and the table/index/sourcetype on each
  platform. If the needed telemetry is not collected, say so: that gap is a finding.
- **Detection type**: signature (exact IOC), behavioural (pattern of activity), anomaly/threshold
  (rate or rarity), correlation (sequence across events). Prefer behaviour over IOCs; hashes and
  IPs age in days.
- **Expected volume and false positives**: who legitimately does this?

## 2. Write the Sigma rule

Follow `references/sigma-guide.md`: generic Sigma field names for the log source category,
modifiers (`endswith`, `contains`, `windash`, `re`, `cidr`, `base64offset`), named selections and
filters, ATT&CK tags, `falsepositives`, `level`, a fresh UUID. Keep it readable: a reviewer should
understand the logic in 30 seconds.

When the detection needs features Sigma expresses poorly (multi-event sequences, aggregations over
time, joins with asset or identity data), write Sigma for the core event logic if possible, mark the
correlation as platform-specific and write it natively in step 3.

## 3. Translate to each platform

Use `references/platform-translation.md`.

- **With sigma-cli installed**, convert, then hand-tune:
  `sigma convert -t kusto -p microsoft_xdr rule.yml` (Defender XDR, and Sentinel with the XDR
  connector), `-t kusto -p sentinel_asim` (Sentinel ASIM), `-t splunk -p splunk_windows`,
  `-t secops -p secops_udm` (UDM search) and `-t secops -p secops_udm -f yara_l` (YARA-L rule),
  `-t esql -p ecs_windows`, `-t eql -p ecs_windows`.
- **Without it**, translate by hand using the field-mapping tables in the reference.
- **Always hand-tune** converter output: add the index/table/sourcetype and time range, use the
  platform's efficient operators (`has`/`in~` in KQL, `IN` and `tstats` in Splunk, `re.regex` and
  `match` windows in YARA-L, specific index patterns in Elastic), project useful fields for the
  analyst, and check that case sensitivity and path escaping survived conversion.

## 4. File-based detection (YARA)

When the input includes a sample or malware report with stable strings or byte patterns, write a
YARA rule following `references/yara-guide.md`: magic-byte and size guard, a mix of unique strings
and code/byte patterns, a condition that tolerates small variants. Compile-test it
(`yara -w rule.yar /dev/null` or yara-python) and, when samples and a goodware folder are
available, run it against both.

## 5. Test

Follow `references/testing-and-tuning.md`:

1. **Syntax**: Sigma parses (pySigma or `sigma check`); YARA compiles; KQL/SPL/YARA-L/ES|QL are
   checked by the user in their console, or by Claude through a connected platform tool if one
   exists.
2. **True positives**: write 1-3 synthetic log events that must match (JSON in the platform's
   schema), and point to a safe way to generate real telemetry in the user's lab (for example
   the matching Atomic Red Team test by technique and test number). Do not write new offensive
   tooling to produce test data.
3. **True negatives**: 1-3 near-miss events that must not match (legitimate admin activity).
4. **Backtest**: give the user a hunting version of the query over 14-30 days to measure volume
   before enabling alerting.

## 6. Tune

Reduce false positives with narrow, documented exclusions (exact parent and child pair, signed
publisher plus path, a specific service account on specific hosts), never broad ones (whole hosts,
all of `C:\Program Files`, all SYSTEM activity) without stating the blind spot it creates. Record
each exclusion with the reason and an owner.

## 7. Package and hand over

Produce a detection-as-code folder per detection, layout in `references/testing-and-tuning.md`:
Sigma source, one file per platform, tests, and a README with purpose, ATT&CK mapping, data
sources, triage steps for the analyst who receives the alert, known false positives, and severity.
Deliver files when a shell is available; otherwise put each rule in its own fenced code block.

Finish with a one-line coverage note: technique(s) covered, platforms delivered, telemetry gaps
found.

## Guardrails

- Rules describe and detect adversary behaviour; they never need working attack code. When an
  example command line is required for a test event, use a clearly inert one (for example an
  encoded `Write-Output "detection-test"`).
- Do not invent table names, fields or event codes. If unsure whether a field exists on the user's
  platform, say so and give the query to check the schema (`getschema` in KQL, `| fieldsummary` in
  Splunk, UDM field explorer in SecOps, `FROM index | LIMIT 1` in ES|QL).
