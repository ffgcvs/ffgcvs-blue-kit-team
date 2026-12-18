# Triage record template

Use this structure for a single finding. Keep the whole record under one page.

```markdown
# <ID>: <short title>

| Field | Value |
|---|---|
| Target | <system / repo / image / host> (<environment>) |
| Scope | Owned/maintained by <user or team> |
| Source | <scanner / advisory / report and date> |
| Component | <package or product> <installed version> (fixed in <version>) |
| Verdict | Confirmed / Likely / Not affected / Not reachable / Needs info |
| Confidence | High / Medium / Low |
| Priority | Act / Attend / Track* / Track |
| Owner | <team or person> |
| Due | <date from timeline or org SLA> |

## Why this priority
<2-3 sentences: CVSS vector highlights, EPSS (date), KEV status, exposure, impact, controls>

## Evidence
1. Presence: <command/file → result>
2. Configuration: <...>
3. Reachability: <...>
4. Exposure/controls: <...>
5. Proof-of-condition (if run): <environment, steps, result, state restored>

## Fix
- Primary: <upgrade/patch/config change, exact change>
- Interim mitigation: <if needed>
- How to verify the fix: <command or test>

## Detection
<offered / created / not applicable, with link to detection package>
```

## Batch summary (multiple findings)

```markdown
| # | ID | Component | Verdict | Priority | Fix | Owner | Due |
|---|---|---|---|---|---|---|---|
```

Sort by priority, then by EPSS percentile. Group findings that share one fix (for example "upgrade
base image to X closes 23 findings") into a single row with the count.
