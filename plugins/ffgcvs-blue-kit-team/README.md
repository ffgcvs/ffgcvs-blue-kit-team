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
`ffgcvs/ffgcvs-blue-kit-team`, then add **ffgcvs-blue-kit-team**. You can also zip the
`plugins/ffgcvs-blue-kit-team` folder and add it with **Add > Upload plugin**.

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

The plugin contains only Markdown, JSON and an icon. It has no hooks, no MCP servers, no scripts
and no install-time dependencies. When you use a skill, Claude may:

| Action | When | What leaves your machine |
|---|---|---|
| Run read-only analysis commands (hashing, `file`, `strings`, and tools you already have such as capa, FLOSS or YARA) on a file you provide | Malware analysis, when a shell is available | Nothing. Samples are never executed or uploaded |
| Look up CVE data on public services: NVD (`services.nvd.nist.gov`), FIRST EPSS (`api.first.org`) and the CISA Known Exploited Vulnerabilities catalog (`www.cisa.gov`) | Vulnerability triage, using the session's web tools | Only the CVE IDs you ask about |
| Look up a file's SHA-256 in threat-intelligence services you have connected (for example VirusTotal or MalwareBazaar) | Malware analysis | Only the hash |
| Write report, rule and test files to your working folder | All skills | Nothing |

## Optional local tools

Nothing is required. On a machine with a shell, the skills use these when present and otherwise
fall back to standard commands and manual analysis. Install them from their own documentation:

| Tool | Used for | Documentation |
|---|---|---|
| capa | Capabilities mapped to ATT&CK and MBC | https://github.com/mandiant/capa |
| FLOSS | Obfuscated and stack strings | https://github.com/mandiant/flare-floss |
| YARA | Rule compiling and scanning | https://github.com/VirusTotal/yara |
| oletools | Office macros and indicators | https://github.com/decalage2/oletools |
| pefile, LIEF | PE/ELF/Mach-O parsing | https://github.com/erocarrera/pefile, https://lief.re |
| Detect It Easy | Packer and compiler identification | https://github.com/horsicq/Detect-It-Easy |
| Ghidra, rizin | Decompilation and disassembly | https://ghidra-sre.org, https://rizin.re |
| sigma-cli and backends | Converting Sigma to KQL, SPL, YARA-L, ES\|QL, EQL | https://github.com/SigmaHQ/sigma-cli |
| syft, grype, trivy, osv-scanner | SBOMs and dependency scanning | https://github.com/anchore/syft, https://github.com/anchore/grype, https://trivy.dev, https://github.com/google/osv-scanner |

The project repository also has optional companion scripts in its `tools/` folder (CVE enrichment,
static triage, tool check): https://github.com/ffgcvs/ffgcvs-blue-kit-team/tree/main/tools. They
are not part of the plugin and are not installed with it.

## Structure

```
ffgcvs-blue-kit-team/
├── .claude-plugin/plugin.json
├── LICENSE
├── README.md
└── skills/
    ├── vuln-triage/            SKILL.md, references/
    ├── malware-analysis/       SKILL.md, references/
    └── detection-engineering/  SKILL.md, references/
```

## License

MIT. See [LICENSE](LICENSE).
