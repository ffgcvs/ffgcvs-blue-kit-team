# Companion tools (optional)

These scripts are **not part of the plugin** and are not installed with it. They are optional
helpers for people who want the same checks the plugin's skills describe, as ready-made scripts
on their own analysis machine. Download them from this folder and review them before running.

| Script | What it does | Network |
|---|---|---|
| `cve_lookup.py` | Enriches CVE IDs with the NVD record (CVSS, CWE, references), FIRST EPSS score and percentile, and CISA KEV status. Python 3, standard library only. | Sends only the CVE IDs to `services.nvd.nist.gov`, `api.first.org` and `www.cisa.gov`. If you set `NVD_API_KEY`, it is sent only to NVD, as NVD's API expects. |
| `triage.py` | Safe static triage of a suspicious file: hashes, type, entropy, PE headers and imports grouped by capability (uses `pefile` if installed, a built-in parser otherwise), ASCII/UTF-16LE strings and defanged candidate IOCs. Writes `triage.json`, `triage.md`, `iocs.csv`. Reads bytes only and never executes the file. | None |
| `check_tools.sh` | Lists which analysis tools are available on the machine. Installs nothing. | None |

## Usage

```bash
python3 cve_lookup.py CVE-2021-44228 CVE-2023-4863          # Markdown summary
python3 cve_lookup.py CVE-2021-44228 --json                 # JSON
python3 triage.py ./cases/<sha256>/sample.bin --out ./cases/<sha256>
bash check_tools.sh
```

Handle samples as the plugin's malware-analysis skill describes: work on a copy in a dedicated
case folder, never execute it, never upload it to public services.

## License

MIT, same as the rest of the repository.
