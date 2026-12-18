#!/usr/bin/env python3
"""Enrich one or more CVE IDs with NVD, FIRST EPSS and CISA KEV data.

Usage:
    python3 cve_lookup.py CVE-2021-44228 [CVE-...] [--json]

Standard library only. Needs outbound HTTPS to services.nvd.nist.gov, api.first.org and
www.cisa.gov. Set NVD_API_KEY to raise the NVD rate limit (optional).
Each source fails independently: if one is unreachable the others are still reported.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={cves}"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
UA = "ffgcvs-blue-kit-team-cve-lookup/0.1"


def fetch_json(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def nvd_lookup(cve):
    headers = {}
    key = os.environ.get("NVD_API_KEY")
    if key:
        headers["apiKey"] = key
    data = fetch_json(NVD_URL.format(cve=cve), headers=headers)
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return {"found": False}
    c = vulns[0]["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    metrics = c.get("metrics", {})
    cvss = []
    for key_name, label in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        for m in metrics.get(key_name, []):
            d = m.get("cvssData", {})
            cvss.append({
                "version": label,
                "source": m.get("source"),
                "type": m.get("type"),
                "score": d.get("baseScore"),
                "severity": d.get("baseSeverity") or m.get("baseSeverity"),
                "vector": d.get("vectorString"),
            })
    cwes = sorted({
        d["value"]
        for w in c.get("weaknesses", [])
        for d in w.get("description", [])
        if d.get("value", "").startswith("CWE-")
    })
    refs = [
        {"url": r.get("url"), "tags": r.get("tags", [])}
        for r in c.get("references", [])
    ]
    return {
        "found": True,
        "status": c.get("vulnStatus"),
        "published": c.get("published"),
        "last_modified": c.get("lastModified"),
        "description": desc,
        "cvss": cvss,
        "cwe": cwes,
        "nvd_kev": {
            "date_added": c.get("cisaExploitAdd"),
            "due": c.get("cisaActionDue"),
            "action": c.get("cisaRequiredAction"),
        } if c.get("cisaExploitAdd") else None,
        "exploit_refs": [r["url"] for r in refs if "Exploit" in (r.get("tags") or [])],
        "patch_refs": [r["url"] for r in refs if "Patch" in (r.get("tags") or [])],
        "advisory_refs": [r["url"] for r in refs if "Vendor Advisory" in (r.get("tags") or [])],
    }


def epss_lookup(cves):
    data = fetch_json(EPSS_URL.format(cves=",".join(cves)))
    out = {}
    for row in data.get("data", []):
        out[row["cve"].upper()] = {
            "epss": float(row["epss"]),
            "percentile": float(row["percentile"]),
            "date": row.get("date"),
        }
    return out


def kev_lookup(cves):
    data = fetch_json(KEV_URL, timeout=60)
    wanted = {c.upper() for c in cves}
    out = {}
    for v in data.get("vulnerabilities", []):
        cid = v.get("cveID", "").upper()
        if cid in wanted:
            out[cid] = {
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "name": v.get("vulnerabilityName"),
                "date_added": v.get("dateAdded"),
                "due": v.get("dueDate"),
                "required_action": v.get("requiredAction"),
                "ransomware_use": v.get("knownRansomwareCampaignUse"),
            }
    return {"catalog_version": data.get("catalogVersion"), "matches": out}


def safe(fn, *args):
    try:
        return fn(*args), None
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ValueError, KeyError) as e:
        return None, f"{type(e).__name__}: {e}"


def epss_band(e):
    if e is None:
        return "unknown"
    if e["epss"] >= 0.1 or e["percentile"] >= 0.95:
        return "high"
    if e["epss"] >= 0.01:
        return "moderate"
    return "low"


def render_md(results, errors):
    lines = []
    for cve, r in results.items():
        lines.append(f"## {cve}")
        nvd = r.get("nvd")
        if nvd and nvd.get("found"):
            lines.append(f"- NVD status: {nvd['status']} (published {nvd['published'][:10] if nvd['published'] else '?'})")
            for c in nvd["cvss"]:
                lines.append(f"- CVSS {c['version']} [{c['type']}, {c['source']}]: {c['score']} {c['severity'] or ''} `{c['vector']}`")
            if nvd["cwe"]:
                lines.append(f"- CWE: {', '.join(nvd['cwe'])}")
            lines.append(f"- Description: {nvd['description']}")
            for label, key in (("Vendor advisories", "advisory_refs"), ("Patches", "patch_refs"), ("Exploit references", "exploit_refs")):
                if nvd[key]:
                    lines.append(f"- {label}: " + ", ".join(nvd[key][:5]))
        elif nvd is not None:
            lines.append("- NVD: not found")
        e = r.get("epss")
        if e:
            lines.append(f"- EPSS: {e['epss']:.4f} ({e['percentile'] * 100:.1f}th percentile) on {e['date']} → {epss_band(e)}")
        elif "epss" in r:
            lines.append("- EPSS: no score")
        k = r.get("kev")
        if k:
            lines.append(f"- **CISA KEV: YES**, added {k['date_added']}, due {k['due']}, ransomware use: {k['ransomware_use']}")
            lines.append(f"  - Required action: {k['required_action']}")
        elif "kev" in r:
            lines.append("- CISA KEV: not listed")
        lines.append("")
    if errors:
        lines.append("### Lookup errors")
        for src, msg in errors.items():
            lines.append(f"- {src}: {msg}")
    return "\n".join(lines)


def main(argv):
    as_json = "--json" in argv
    cves = [a.upper() for a in argv if not a.startswith("--")]
    bad = [c for c in cves if not CVE_RE.match(c)]
    if not cves or bad:
        print(__doc__.strip(), file=sys.stderr)
        if bad:
            print(f"\nNot a CVE ID: {', '.join(bad)}", file=sys.stderr)
        return 2

    results = {c: {} for c in cves}
    errors = {}

    epss, err = safe(epss_lookup, cves)
    if err:
        errors["EPSS"] = err
    else:
        for c in cves:
            results[c]["epss"] = epss.get(c)

    kev, err = safe(kev_lookup, cves)
    if err:
        errors["CISA KEV"] = err
    else:
        for c in cves:
            results[c]["kev"] = kev["matches"].get(c)

    delay = 0 if os.environ.get("NVD_API_KEY") else 6
    for i, c in enumerate(cves):
        if i and delay:
            time.sleep(delay)  # public NVD limit: 5 requests per 30 s
        nvd, err = safe(nvd_lookup, c)
        if err:
            errors[f"NVD {c}"] = err
        else:
            results[c]["nvd"] = nvd

    if as_json:
        print(json.dumps({"results": results, "errors": errors}, indent=2))
    else:
        print(render_md(results, errors))
    return 0 if len(errors) < 3 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
