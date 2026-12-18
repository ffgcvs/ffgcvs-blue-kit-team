---
name: vuln-triage
description: >
  This skill should be used when the user asks to "triage a CVE", "is this vulnerability real",
  "are we affected by", "check this scanner finding", "prioritise these vulns", "verify this
  bug bounty report", "validate this pentest finding", "false positive or not", or shares
  Trivy/Grype/Snyk/Nessus/Qualys/Dependabot/OSV output, an advisory or a CVE ID and wants to know
  whether it affects a system they own or maintain and what to do about it.
metadata:
  version: "0.1.0"
---

# Vulnerability triage and verification

Decide, for a system the user owns or maintains, whether a reported vulnerability is real,
reachable and urgent, and what to do about it. Work from evidence, not from the scanner's word.

## 0. Confirm scope (one line)

Before analysis, establish two things and record them in the report header:

- **Target**: which system, service, repo, image or host, and which environment (prod, staging, dev).
- **Relationship**: the user owns, maintains or is responsible for defending it.

If the conversation already makes both clear, do not ask; just record them. If the target belongs
to a third party the user does not maintain (someone else's website, a vendor's SaaS), stop the
verification work and explain that it falls outside this workflow. Offer to help draft a report to
the vendor's security contact or disclosure programme instead.

## 1. Understand the vulnerability

1. Identify the CVE/GHSA/vendor ID, affected product, vulnerable versions, fixed versions,
   vulnerability class (CWE), preconditions (auth, config, feature flags, platform) and the
   vulnerable component (function, endpoint, module).
2. Enrich with public data using the session's web fetch or search tools: the NVD record
   (description, CVSS vectors, CWE, references tagged Patch, Vendor Advisory or Exploit), the FIRST
   EPSS score and percentile (record the date; it changes daily), and whether the CVE is in the
   CISA Known Exploited Vulnerabilities catalog. Useful public endpoints, queried by CVE ID only:
   `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>` and
   `https://api.first.org/data/v1/epss?cve=<CVE>`, plus CISA's KEV catalog page. For libraries,
   also read the GitHub advisory database and OSV entries.
3. Read the vendor advisory and the fix commit or patch diff when available. The patch is the most
   reliable description of the precondition and the vulnerable code path.

## 2. Verify non-intrusively first

Work through these checks in order, stopping when the answer is clear. Detailed methods per
vulnerability class are in `references/verification-methods.md`.

1. **Presence**: is the vulnerable component actually installed, at a vulnerable version? Use
   package manifests, lockfiles, SBOMs (syft), container image inspection, `--version` output,
   OS package databases. Watch for backported fixes (Debian/Ubuntu/RHEL patch a CVE without bumping
   the upstream version); check the distro security tracker.
2. **Configuration**: are the preconditions met? Feature enabled, module loaded, vulnerable
   option set, default credentials present.
3. **Reachability**: does the user's code or deployment ever reach the vulnerable code path? For
   libraries: is the vulnerable function imported and called, with attacker-influenced input? For
   services: is the vulnerable endpoint or port exposed, and to whom (internet, internal, localhost)?
4. **Exposure and compensating controls**: authentication required, network segmentation, WAF
   rules, EDR, sandboxing, read-only filesystems, seccomp/AppArmor.

Record each check with the evidence used (command, file, line, config key) so the verdict is
reproducible.

## 3. Proof-of-condition (only when needed)

Use this step only when steps 1-2 leave the verdict genuinely uncertain *and* the finding would be
high priority if real. All of the following must hold, otherwise stay with non-intrusive evidence
and mark the verdict "Likely" rather than "Confirmed":

- The test runs against a **non-production** copy the user owns (staging, a local container, a
  lab VM). Never production, even if the user offers.
- The test proves the *condition* only: a harmless marker, a distinguishable response, a version
  banner, a benign file read of a planted canary, a timing difference. No payloads that execute
  attacker-controlled code beyond printing a marker, no persistence, no access to real data, no
  lateral movement, no denial of service, no credential use.
- Prefer existing, published checks (vendor test cases, the project's own regression test for the
  fix, maintained scanner templates) over writing new test code.
- Write down the exact steps, expected result for vulnerable vs patched, and how to restore state.
  Present this plan to the user before anything is run.

## 4. Prioritise

Apply `references/prioritisation.md`: combine severity (CVSS), likelihood of exploitation (EPSS,
KEV, public exploit availability), and context (exposure, asset criticality, data sensitivity,
compensating controls) into an SSVC-style decision: **Act**, **Attend**, **Track\***, **Track**.
State the reasoning in two or three sentences; never just echo the scanner's severity.

## 5. Recommend a fix

Give the most direct remediation first (upgrade to version X, apply vendor patch, change config
key Y), then interim mitigations if the fix cannot ship quickly (disable feature, restrict access,
WAF rule, virtual patch), each with how to verify it worked. For dependency findings, include the
exact manifest change and note breaking-change risk if it is a major-version bump.

## 6. Write the triage record

Use `references/report-template.md`. Keep it short: verdict, confidence, priority, evidence,
fix, owner, due date. Deliver as a Markdown file in the working folder when there is a shell;
otherwise in the reply. For batches of findings (a full scanner export), produce one summary table
sorted by priority plus a short record for each Act/Attend item; group duplicates by root cause
(one base-image upgrade often closes dozens of findings).

## 7. Hand off to detection

When the verdict is Confirmed or Likely and the issue is exposed, offer to create detections for
exploitation attempts or post-exploitation behaviour using the `detection-engineering` skill. Pass
it: the vulnerable endpoint or process, the observable precondition, expected log sources, and
the relevant ATT&CK technique (commonly T1190 Exploit Public-Facing Application, T1203, T1068).

## Verdict vocabulary

| Verdict | Meaning |
|---|---|
| Confirmed | Vulnerable version present, preconditions met, path reachable; proven by evidence or a lab proof-of-condition |
| Likely | Present and probably reachable, but at least one precondition not fully proven |
| Not affected | Component absent, fixed version or backport present, or precondition provably not met |
| Not reachable | Component present at a vulnerable version but the vulnerable path is never reached; still schedule the upgrade at low priority |
| Needs info | Missing evidence; list exactly what is needed |

State confidence (high, medium, low) alongside the verdict.
