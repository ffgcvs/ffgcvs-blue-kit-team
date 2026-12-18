# ffgcvs-blue-kit-team

Defensive security workflows for Claude. The plugin covers three jobs a security team does every
week on systems it owns or maintains: deciding whether a reported vulnerability is real and urgent,
working out what a suspicious file does, and turning what was learned into tested detections for
the SIEM.

> Community plugin. Not affiliated with or endorsed by Anthropic. It is designed with the work
> covered by Anthropic's Cyber Verification Program **Defense Access** tier in mind (vulnerability
> triage and verification, malware analysis and reverse engineering, detection engineering).

## Skills

| Skill | What it does |
|---|---|
| `vuln-triage` | Takes a CVE, scanner finding, bug-bounty report or advisory and works out whether it really affects *your* system: version and configuration checks, reachability, exposure, then prioritisation (CVSS + EPSS + CISA KEV, SSVC-style decision) and fix guidance. If non-intrusive checks are inconclusive, it can design a minimal, benign proof-of-condition to run **only against your own non-production copy**, and shows you the plan before anything runs. |
| `malware-analysis` | Static triage of a suspicious file (hashes, type, strings, headers, imports, entropy, macros, scripts), capability mapping with capa/YARA when installed, guided reverse engineering of key functions, IOC extraction (defanged) and an ATT&CK-mapped report. Hash lookups only; samples are never uploaded or executed. |
| `detection-engineering` | Turns a behaviour, IOC set, ATT&CK technique or malware report into a Sigma rule (the source of truth), then translates and tunes it for Microsoft Sentinel / Defender XDR (KQL), Splunk (SPL), Google SecOps (YARA-L 2.0 and UDM search) and Elastic (ES\|QL / EQL), plus YARA for files. Includes test events, false-positive tuning and a detection-as-code package. |

The skills hand off to each other: malware reports and vulnerability triage both end by offering
detections for what was found.

## Install

**Claude Code**

```bash
claude plugin marketplace add ffgcvs/ffgcvs-blue-kit-team
claude plugin install ffgcvs-blue-kit-team@ffgcvs-plugins
```

**Claude app (web or desktop)**: open Plugins, choose **Add > Add marketplace**, enter
`ffgcvs/ffgcvs-blue-kit-team`, then add **ffgcvs-blue-kit-team**. Alternatively download a release zip of the
`plugins/ffgcvs-blue-kit-team` folder and use **Add > Upload plugin**.

## Usage examples

- "Triage CVE-2026-XXXXX against our nginx fleet, here's the `nginx -V` output"
- "Is this Trivy finding real? Here's the SBOM and the code that imports the library"
- "Analyse this suspicious invoice.docm we found in the mailbox"
- "Static triage on this EXE and give me IOCs"
- "Write a detection for encoded PowerShell launched by Office apps, for Sentinel and Splunk"
- "Turn the malware report into detections for Google SecOps"
- "Write a YARA rule for this sample family"

## Responsible use

- **Scope.** Every skill confirms the target in one line and records it in the report header.
  The workflows are for systems you own, maintain or are authorised to defend. Third-party
  systems are out of scope; the vulnerability skill offers to draft a disclosure report instead.
- **Exploitation stays minimal and lab-only.** Vulnerability verification is non-intrusive first.
  A proof-of-condition is benign (no payloads, persistence, data access or lateral movement) and
  runs only against a non-production copy you own.
- **Sample handling.** Samples are never executed on the machine Claude runs on and never uploaded
  to public services. Network IOCs are defanged in reports.
- **Access.** The plugin does not change what your Claude account is allowed to do. Without
  verified access, some steps (for example deep malware reverse engineering or vulnerability
  validation) may be interrupted by Claude's cyber safeguards.

## What the plugin runs, sends and fetches

The plugin has no hooks, no MCP servers and no install-time dependencies. It contains three
scripts that Claude runs only when a skill calls for them:

| Script | Runs | Network |
|---|---|---|
| `skills/vuln-triage/scripts/cve_lookup.py` | Python 3, standard library only | Sends the CVE IDs you ask about (nothing else) to three public services: `services.nvd.nist.gov` (NVD CVE API 2.0), `api.first.org` (FIRST EPSS API) and `www.cisa.gov` (CISA Known Exploited Vulnerabilities JSON feed). If `NVD_API_KEY` is set in your environment, it is sent only to NVD as the `apiKey` header that NVD's API expects. |
| `skills/malware-analysis/scripts/triage.py` | Python 3, standard library; uses `pefile`, `ssdeep`, `tlsh` only if you already have them | None. Reads the file's bytes and writes `triage.json`, `triage.md` and `iocs.csv` to the output folder you choose. Never executes the file. |
| `skills/malware-analysis/scripts/check_tools.sh` | Bash | None. Checks which analysis tools are on your `PATH`; installs nothing. |

Elsewhere the skills may suggest SHA-256 hash lookups in threat-intelligence services you already
use (for example VirusTotal or MalwareBazaar). Claude makes those lookups only with tools you have
connected, and never uploads files.

## Optional local tools

Nothing is required. On a machine with a shell, the skills use these when present and fall back to
the bundled scripts and manual analysis when they are not:

```bash
pip install pefile lief yara-python oletools dnfile flare-capa flare-floss sigma-cli
sigma plugin install kusto secops splunk elasticsearch
```

Run `bash skills/malware-analysis/scripts/check_tools.sh` to see what is installed. Sigma backends
pin different pySigma versions; if pip reports conflicts, use one virtualenv per backend group.

## Structure

```
ffgcvs-blue-kit-team/
├── .claude-plugin/plugin.json
├── LICENSE
├── README.md
└── skills/
    ├── vuln-triage/            SKILL.md, references/, scripts/cve_lookup.py
    ├── malware-analysis/       SKILL.md, references/, scripts/triage.py, scripts/check_tools.sh
    └── detection-engineering/  SKILL.md, references/
```

## License

MIT. See [LICENSE](LICENSE).
