#!/usr/bin/env bash
# Report which security analysis tools are available on this machine. Read-only; installs nothing.
# Usage: bash check_tools.sh

have() { command -v "$1" >/dev/null 2>&1; }
pymod() { python3 -c "import $1" >/dev/null 2>&1; }

row() { # name, status, purpose
  printf '%-22s %-9s %s\n' "$1" "$2" "$3"
}

check_cmd() { # display-name, purpose, candidate commands...
  local name="$1" purpose="$2"; shift 2
  for c in "$@"; do
    if have "$c"; then row "$name" "yes" "$purpose ($c)"; return; fi
  done
  row "$name" "-" "$purpose"
}

check_py() { # display-name, module, purpose
  if pymod "$2"; then row "$1" "yes" "$3 (python: $2)"; else row "$1" "-" "$3"; fi
}

echo "== Core =="
check_cmd "python3" "bundled scripts" python3
check_cmd "file" "file type" file
check_cmd "strings" "basic strings" strings
check_cmd "7z" "extract archives/ISO without mounting" 7z 7zz 7za
check_cmd "unzip" "OOXML/zip listing" unzip

echo
echo "== Malware analysis =="
check_cmd "capa" "capabilities -> ATT&CK/MBC" capa
check_cmd "floss" "obfuscated/stack strings" floss
check_cmd "yara" "YARA scanning/compiling" yara
check_cmd "diec" "Detect It Easy (packer/compiler)" diec
check_cmd "exiftool" "metadata" exiftool
check_cmd "upx" "static UPX unpacking (on a copy)" upx
check_cmd "ssdeep" "fuzzy hashing" ssdeep
check_cmd "olevba" "Office macros (oletools)" olevba
check_cmd "oleid" "Office indicators (oletools)" oleid
check_cmd "pdfid" "PDF indicators" pdfid pdfid.py
check_cmd "pdf-parser" "PDF objects" pdf-parser pdf-parser.py
check_cmd "lnkparse" "LNK parsing" lnkparse
check_cmd "ilspycmd" ".NET decompiler" ilspycmd
check_cmd "rizin/radare2" "disassembly/xrefs" rizin r2
check_cmd "ghidra-headless" "decompilation" analyzeHeadless
check_cmd "readelf" "ELF headers" readelf
check_cmd "vol" "Volatility 3 memory analysis" vol vol.py volatility3
check_py  "pefile" pefile "PE parsing"
check_py  "lief" lief "PE/ELF/Mach-O parsing"
check_py  "yara-python" yara "YARA from Python"
check_py  "dnfile" dnfile ".NET metadata"
check_py  "oletools" oletools "Office analysis library"

echo
echo "== Vulnerability triage =="
check_cmd "syft" "SBOM generation" syft
check_cmd "grype" "SBOM/image vuln scan" grype
check_cmd "trivy" "image/fs/IaC scan" trivy
check_cmd "osv-scanner" "lockfile scan via OSV" osv-scanner
check_cmd "govulncheck" "Go call-graph reachability" govulncheck
check_cmd "nmap" "service/version checks (own staging only)" nmap
check_cmd "openssl" "TLS checks" openssl

echo
echo "== Detection engineering =="
check_cmd "sigma-cli" "Sigma check/convert" sigma
check_py  "pySigma" sigma "Sigma library"
if have sigma; then
  echo "   installed Sigma backends/pipelines:"
  sigma list targets 2>/dev/null | sed 's/^/     /' | head -20
fi

echo
echo "Legend: yes = available, - = not found. Missing tools are optional; the skills fall back to"
echo "the bundled Python scripts and manual analysis."
