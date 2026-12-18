#!/usr/bin/env python3
"""Safe static triage of a suspicious file. Reads bytes only; never executes, imports or opens it.

Usage:
    python3 triage.py <file> [--out DIR] [--min-len N] [--max-strings N] [--raw-iocs]

Writes DIR/triage.json, DIR/triage.md and DIR/iocs.csv (defanged unless --raw-iocs) and prints
the Markdown summary. Standard library only; uses pefile, ssdeep, tlsh if installed.
"""
import argparse
import csv
import datetime as dt
import hashlib
import ipaddress
import json
import math
import os
import re
import struct
import sys
from collections import Counter

MAX_READ = 256 * 1024 * 1024        # hash the whole file, but only load up to 256 MB
STRINGS_SCAN = 64 * 1024 * 1024     # extract strings from the first 64 MB

MAGIC = [
    (b"MZ", 0, "PE/DOS executable (MZ)"),
    (b"\x7fELF", 0, "ELF"),
    (b"\xcf\xfa\xed\xfe", 0, "Mach-O 64-bit (LE)"),
    (b"\xce\xfa\xed\xfe", 0, "Mach-O 32-bit (LE)"),
    (b"\xca\xfe\xba\xbe", 0, "Mach-O universal / Java class"),
    (b"%PDF", 0, "PDF"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "OLE compound file (legacy Office, MSI)"),
    (b"PK\x03\x04", 0, "ZIP container (OOXML/JAR/APK/ZIP)"),
    (b"Rar!\x1a\x07", 0, "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive"),
    (b"\x1f\x8b", 0, "gzip"),
    (b"{\\rtf", 0, "RTF document"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, "Windows shortcut (LNK)"),
    (b"CD001", 0x8001, "ISO 9660 image"),
    (b"conectix", 0, "VHD image"),
    (b"vhdxfile", 0, "VHDX image"),
    (b"MSCF", 0, "Microsoft Cabinet"),
    (b"\x4d\x44\x4d\x50\x93\xa7", 0, "Windows minidump"),
]

SUSPICIOUS_APIS = {
    "process_injection": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
                          "NtCreateThreadEx", "RtlCreateUserThread", "NtMapViewOfSection", "NtUnmapViewOfSection",
                          "ZwUnmapViewOfSection", "QueueUserAPC", "NtQueueApcThread", "SetThreadContext",
                          "ResumeThread", "VirtualProtectEx"],
    "persistence": ["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW", "CreateServiceA",
                    "CreateServiceW", "ChangeServiceConfigA", "ChangeServiceConfigW", "StartServiceA", "StartServiceW"],
    "credential_access": ["MiniDumpWriteDump", "CredEnumerateA", "CredEnumerateW", "CryptUnprotectData",
                          "LsaRetrievePrivateData", "LsaEnumerateLogonSessions", "SamConnect"],
    "input_capture": ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
                      "GetClipboardData", "BitBlt", "GetForegroundWindow"],
    "network": ["InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "InternetConnectA",
                "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW", "WinHttpOpen", "WinHttpConnect",
                "WinHttpSendRequest", "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup", "connect",
                "send", "recv", "DnsQuery_A", "DnsQuery_W", "gethostbyname", "getaddrinfo"],
    "crypto": ["CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptImportKey", "CryptGenRandom",
               "BCryptEncrypt", "BCryptDecrypt", "BCryptGenRandom", "CryptAcquireContextA", "CryptAcquireContextW"],
    "anti_analysis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                      "OutputDebugStringA", "GetTickCount", "QueryPerformanceCounter", "NtSetInformationThread"],
    "execution": ["CreateProcessA", "CreateProcessW", "WinExec", "ShellExecuteA", "ShellExecuteW",
                  "ShellExecuteExA", "ShellExecuteExW", "CreateProcessWithTokenW", "CreateProcessAsUserA",
                  "CreateProcessAsUserW"],
    "dynamic_resolution": ["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress",
                           "LdrLoadDll", "LdrGetProcedureAddress"],
    "privilege": ["AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueA", "LookupPrivilegeValueW",
                  "ImpersonateLoggedOnUser", "DuplicateTokenEx"],
    "file_enumeration": ["FindFirstFileA", "FindFirstFileW", "FindNextFileA", "FindNextFileW", "GetLogicalDrives",
                         "GetDriveTypeA", "GetDriveTypeW"],
}
API_TO_CAP = {api.lower(): cap for cap, apis in SUSPICIOUS_APIS.items() for api in apis}

COMMON_TLDS = {
    "com", "net", "org", "info", "biz", "io", "co", "xyz", "top", "online", "site", "club", "app", "dev", "cloud",
    "store", "shop", "live", "pro", "me", "tv", "cc", "ws", "su", "ru", "cn", "uk", "de", "fr", "br", "in", "jp",
    "kr", "nl", "pl", "it", "es", "us", "ca", "au", "ir", "kp", "ua", "tk", "ml", "ga", "cf", "gq", "pw", "icu",
    "vip", "work", "link", "click", "space", "website", "tech", "gov", "edu", "mil", "int", "onion", "eu", "ch",
    "se", "no", "fi", "dk", "be", "at", "cz", "ro", "hu", "gr", "pt", "tr", "mx", "ar", "cl", "za", "ng", "sg",
    "hk", "tw", "vn", "th", "id", "my", "ph", "pk", "bd", "lk", "nz", "ie", "is", "lv", "lt", "ee", "by", "kz",
}
FILEISH_TLDS = {"dll", "exe", "sys", "pdb", "txt", "dat", "ini", "log", "tmp", "bat", "cmd", "ps1", "vbs", "js",
                "py", "so", "cpp", "h", "c", "cs", "xml", "json", "png", "jpg", "gif", "ico", "zip", "pdf", "doc",
                "docx", "xls", "xlsx", "lnk", "msi", "ocx", "drv", "cpl", "scr", "jar", "class", "md"}

RE_URL = re.compile(rb"(?i)\b(?:https?|ftp|wss?)://[^\s\"'<>\x00-\x1f\\^`{|}]{4,2048}")
RE_IPV4 = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b")
RE_DOMAIN = re.compile(rb"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b")
RE_EMAIL = re.compile(rb"(?i)\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}\b")
RE_REG = re.compile(rb"(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU)\\[^\x00-\x1f\"']{3,300}")
RE_WINPATH = re.compile(rb"(?i)(?:\b[a-z]:\\|%[a-z_]+%\\|\\\\\?\\)[^\x00-\x1f\"'<>|*?]{3,260}")
RE_UNIXPATH = re.compile(rb"(?<![\w/])/(?:etc|tmp|var|usr|bin|sbin|dev|proc|home|root|Library|Users|opt)/[\w.\-/]{2,200}")
RE_MUTEX = re.compile(rb"\b(?:Global|Local)\\{1,2}[\w\-{}.]{3,100}")
RE_B64 = re.compile(rb"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")


def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def detect_type(head, path):
    for magic, off, label in MAGIC:
        if head[off:off + len(magic)] == magic:
            return label
    text = head[:4096]
    if text.startswith(b"#!"):
        return "Script with shebang: " + text.split(b"\n", 1)[0][2:].decode(errors="replace").strip()
    try:
        sample = text.decode("utf-8")
        low = sample.lower()
        for kw, label in (("powershell", "Text: likely PowerShell"), ("<script", "Text: HTML/HTA with script"),
                          ("wscript", "Text: likely VBScript/JScript"), ("@echo off", "Text: batch script"),
                          ("function", "Text: likely script")):
            if kw in low:
                return label
        return "Text (UTF-8/ASCII)"
    except UnicodeDecodeError:
        if text[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return "Text (UTF-16 with BOM)"
    return "Unknown binary (ext: %s)" % (os.path.splitext(path)[1] or "none")


def extract_strings(data, min_len):
    """Return (ascii_strings, utf16le_strings)."""
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    wide_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    ascii_s = [m.group().decode("ascii") for m in ascii_re.finditer(data)]
    wide_s = [m.group().decode("utf-16le") for m in wide_re.finditer(data)]
    return ascii_s, wide_s


def defang(kind, value):
    if kind in ("url",):
        v = re.sub(r"(?i)^http", "hxxp", value)
        v = re.sub(r"(?i)^ftp", "fxp", v)
        host_end = v.find("/", v.find("://") + 3)
        host_end = len(v) if host_end == -1 else host_end
        return v[:host_end].replace(".", "[.]") + v[host_end:]
    if kind in ("domain", "ip"):
        return value.replace(".", "[.]")
    if kind == "email":
        return value.replace("@", "[@]").replace(".", "[.]")
    return value


def extract_iocs(blobs):
    found = {k: set() for k in ("url", "ip", "domain", "email", "registry", "path", "mutex", "base64")}
    for blob in blobs:
        for m in RE_URL.finditer(blob):
            found["url"].add(m.group().decode("latin-1").rstrip(".,);]"))
        for m in RE_IPV4.finditer(blob):
            ip = m.group().decode()
            host = ip.split(":")[0]
            try:
                addr = ipaddress.ip_address(host)
            except ValueError:
                continue
            if host in ("0.0.0.0", "255.255.255.255") or host.startswith("0."):
                continue
            found["ip"].add(ip + (" (non-public)" if (addr.is_private or addr.is_loopback or addr.is_reserved
                                                       or addr.is_link_local or addr.is_multicast) else ""))
        for m in RE_EMAIL.finditer(blob):
            found["email"].add(m.group().decode("latin-1"))
        for m in RE_DOMAIN.finditer(blob):
            d = m.group().decode("latin-1").lower()
            tld = d.rsplit(".", 1)[-1]
            if tld in FILEISH_TLDS or tld not in COMMON_TLDS:
                continue
            if re.fullmatch(r"[\d.]+", d):
                continue
            found["domain"].add(d)
        for m in RE_REG.finditer(blob):
            found["registry"].add(m.group().decode("latin-1").strip())
        for m in RE_WINPATH.finditer(blob):
            found["path"].add(m.group().decode("latin-1").strip())
        for m in RE_UNIXPATH.finditer(blob):
            found["path"].add(m.group().decode("latin-1"))
        for m in RE_MUTEX.finditer(blob):
            found["mutex"].add(m.group().decode("latin-1"))
        for m in RE_B64.finditer(blob):
            s = m.group()
            if len(s) % 4 == 0 and len(set(s)) > 16:
                found["base64"].add(s[:120].decode() + ("..." if len(s) > 120 else "") + f" (len {len(s)})")
    # drop domains that only appear inside URLs or emails? Keep them: they are pivots in their own right.
    return {k: sorted(v) for k, v in found.items()}


# ---------- minimal PE parser (fallback when pefile is not installed) ----------

def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def _cstr(b, o, limit=512):
    end = b.find(b"\x00", o, o + limit)
    return b[o:end if end != -1 else o + limit].decode("latin-1", errors="replace")


def parse_pe_builtin(data):
    info = {"parser": "builtin"}
    e_lfanew = _u32(data, 0x3C)
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return {"parser": "builtin", "error": "MZ header without PE signature (DOS stub or corrupt)"}
    coff = e_lfanew + 4
    machine, nsec, ts, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    magic = _u16(data, opt)
    pe32plus = magic == 0x20B
    info.update({
        "machine": hex(machine),
        "timestamp": ts,
        "timestamp_utc": dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat() if ts else None,
        "characteristics": hex(chars),
        "is_dll": bool(chars & 0x2000),
        "format": "PE32+" if pe32plus else "PE32",
        "entry_point_rva": hex(_u32(data, opt + 16)),
        "subsystem": _u16(data, opt + (68 if not pe32plus else 68)),
        "dll_characteristics": hex(_u16(data, opt + 70)),
    })
    dd_off = opt + (96 if not pe32plus else 112)
    ndd = _u32(data, opt + (92 if not pe32plus else 108))
    dirs = []
    for i in range(min(ndd, 16)):
        dirs.append(struct.unpack_from("<II", data, dd_off + i * 8))
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sec_off + i * 40
        name = data[o:o + 8].rstrip(b"\x00").decode("latin-1", errors="replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
        sch = _u32(data, o + 36)
        raw = data[rptr:rptr + rsize]
        sections.append({
            "name": name, "virtual_address": hex(vaddr), "virtual_size": vsize, "raw_size": rsize,
            "raw_pointer": rptr, "entropy": round(entropy(raw), 3),
            "flags": "".join(f for f, bit in (("R", 0x40000000), ("W", 0x80000000), ("X", 0x20000000)) if sch & bit),
        })
    info["sections"] = sections

    def rva_to_off(rva):
        for s in sections:
            va = int(s["virtual_address"], 16)
            span = max(s["virtual_size"], s["raw_size"])
            if va <= rva < va + span:
                return s["raw_pointer"] + (rva - va)
        return None

    imports = {}
    if len(dirs) > 1 and dirs[1][0]:
        off = rva_to_off(dirs[1][0])
        count = 0
        while off is not None and off + 20 <= len(data) and count < 512:
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, off)
            if not (oft or name_rva or ft):
                break
            name_off = rva_to_off(name_rva)
            dll = _cstr(data, name_off) if name_off is not None else f"<rva {hex(name_rva)}>"
            thunk_off = rva_to_off(oft or ft)
            funcs = []
            step = 8 if pe32plus else 4
            ord_flag = (1 << 63) if pe32plus else (1 << 31)
            n = 0
            while thunk_off is not None and thunk_off + step <= len(data) and n < 4096:
                val = _u64(data, thunk_off) if pe32plus else _u32(data, thunk_off)
                if val == 0:
                    break
                if val & ord_flag:
                    funcs.append(f"ord{val & 0xFFFF}")
                else:
                    hn = rva_to_off(val & 0x7FFFFFFF)
                    funcs.append(_cstr(data, hn + 2) if hn is not None else f"<rva {hex(val)}>")
                thunk_off += step
                n += 1
            imports[dll] = funcs
            off += 20
            count += 1
    info["imports"] = imports
    info["has_security_directory"] = bool(len(dirs) > 4 and dirs[4][0] and dirs[4][1])
    info["is_dotnet"] = bool(len(dirs) > 14 and dirs[14][0])
    info["overlay_size"] = max(0, len(data) - max((s["raw_pointer"] + s["raw_size"] for s in sections), default=len(data)))
    return info


def parse_pe(data):
    try:
        import pefile  # type: ignore
    except ImportError:
        try:
            return parse_pe_builtin(data)
        except (struct.error, IndexError, ValueError) as e:
            return {"parser": "builtin", "error": f"parse failed: {e}"}
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as e:
        return {"parser": "pefile", "error": str(e)}
    ts = pe.FILE_HEADER.TimeDateStamp
    info = {
        "parser": "pefile",
        "machine": hex(pe.FILE_HEADER.Machine),
        "timestamp": ts,
        "timestamp_utc": dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat() if ts else None,
        "is_dll": pe.is_dll(),
        "format": "PE32+" if pe.OPTIONAL_HEADER.Magic == 0x20B else "PE32",
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "subsystem": pe.OPTIONAL_HEADER.Subsystem,
        "dll_characteristics": hex(pe.OPTIONAL_HEADER.DllCharacteristics),
        "imphash": pe.get_imphash() or None,
        "sections": [{
            "name": s.Name.rstrip(b"\x00").decode("latin-1", errors="replace"),
            "virtual_address": hex(s.VirtualAddress), "virtual_size": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData, "raw_pointer": s.PointerToRawData, "entropy": round(s.get_entropy(), 3),
            "flags": "".join(f for f, bit in (("R", 0x40000000), ("W", 0x80000000), ("X", 0x20000000))
                             if s.Characteristics & bit),
        } for s in pe.sections],
        "imports": {},
        "exports": [],
    }
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        info["imports"][entry.dll.decode("latin-1")] = [
            (imp.name.decode("latin-1") if imp.name else f"ord{imp.ordinal}") for imp in entry.imports]
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        info["exports"] = [(e.name.decode("latin-1") if e.name else f"ord{e.ordinal}")
                           for e in pe.DIRECTORY_ENTRY_EXPORT.symbols][:500]
    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    info["has_security_directory"] = bool(sec_dir.VirtualAddress and sec_dir.Size)
    info["is_dotnet"] = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress)
    info["overlay_size"] = len(data) - pe.get_overlay_data_start_offset() if pe.get_overlay_data_start_offset() else 0
    resources = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        for rtype in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            tname = str(rtype.name) if rtype.name else pefile.RESOURCE_TYPE.get(rtype.struct.Id, str(rtype.struct.Id))
            for rid in getattr(rtype, "directory", type("x", (), {"entries": []})).entries:
                for lang in getattr(rid, "directory", type("x", (), {"entries": []})).entries:
                    d = lang.data.struct
                    blob = pe.get_data(d.OffsetToData, d.Size)
                    resources.append({"type": tname, "size": d.Size, "entropy": round(entropy(blob), 3),
                                      "embedded_pe": blob[:2] == b"MZ"})
    info["resources"] = resources[:200]
    return info


def pe_findings(pe):
    notes = []
    caps = {}
    for dll, funcs in pe.get("imports", {}).items():
        for f in funcs:
            cap = API_TO_CAP.get(f.lower())
            if cap:
                caps.setdefault(cap, set()).add(f)
    total_imports = sum(len(v) for v in pe.get("imports", {}).values())
    if total_imports and total_imports < 15:
        notes.append(f"Only {total_imports} imports: possible packing or runtime API resolution")
    for s in pe.get("sections", []):
        if s["entropy"] > 7.2:
            notes.append(f"Section {s['name']!r} entropy {s['entropy']}: likely packed/encrypted")
        if "W" in s["flags"] and "X" in s["flags"]:
            notes.append(f"Section {s['name']!r} is writable and executable")
        if s["name"].upper().startswith("UPX"):
            notes.append("UPX section names present (try `upx -d` on a copy)")
    for r in pe.get("resources", []):
        if r.get("embedded_pe"):
            notes.append(f"Resource of type {r['type']} contains an embedded PE")
        elif r.get("size", 0) > 10000 and r.get("entropy", 0) > 7.5:
            notes.append(f"High-entropy resource ({r['type']}, {r['size']} bytes): possible encrypted payload")
    if pe.get("overlay_size", 0) > 1024:
        notes.append(f"Overlay of {pe['overlay_size']} bytes after last section")
    if pe.get("is_dotnet"):
        notes.append(".NET assembly: decompile with ilspycmd / inspect with dnfile")
    ts = pe.get("timestamp")
    if ts:
        year = dt.datetime.fromtimestamp(ts, dt.timezone.utc).year
        if year < 2000 or year > dt.datetime.now(dt.timezone.utc).year:
            notes.append(f"Compile timestamp year {year} is implausible: likely forged or reproducible-build zeroed")
    return {k: sorted(v) for k, v in caps.items()}, notes


def optional_fuzzy(data):
    out = {}
    try:
        import ssdeep  # type: ignore
        out["ssdeep"] = ssdeep.hash(data)
    except Exception:
        pass
    try:
        import tlsh  # type: ignore
        h = tlsh.hash(data)
        if h and h != "TNULL":
            out["tlsh"] = h
    except Exception:
        pass
    return out


def render_md(r, max_iocs=40):
    L = [f"# Static triage: `{r['file']['name']}`", "",
         "| Field | Value |", "|---|---|"]
    f = r["file"]
    for k in ("size", "type", "md5", "sha1", "sha256", "entropy"):
        L.append(f"| {k} | {f[k]} |")
    for k, v in r.get("fuzzy", {}).items():
        L.append(f"| {k} | {v} |")
    pe = r.get("pe")
    if pe:
        L += ["", "## PE", ""]
        if pe.get("error"):
            L.append(f"- Parse error: {pe['error']}")
        else:
            L.append(f"- {pe.get('format')} {'DLL' if pe.get('is_dll') else 'EXE'}, machine {pe.get('machine')}, "
                     f"compiled {pe.get('timestamp_utc')}, entry {pe.get('entry_point_rva')}, parser {pe.get('parser')}")
            if pe.get("imphash"):
                L.append(f"- imphash: `{pe['imphash']}`")
            L.append(f"- Authenticode directory present: {pe.get('has_security_directory')} (validity not checked)")
            L += ["", "| Section | Raw size | Entropy | Flags |", "|---|---|---|---|"]
            for s in pe.get("sections", []):
                L.append(f"| {s['name']} | {s['raw_size']} | {s['entropy']} | {s['flags']} |")
            if r.get("pe_capabilities"):
                L += ["", "**Imports by capability (leads, not conclusions):**", ""]
                for cap, apis in r["pe_capabilities"].items():
                    L.append(f"- {cap}: {', '.join(apis)}")
            if pe.get("exports"):
                L.append(f"- Exports ({len(pe['exports'])}): {', '.join(pe['exports'][:20])}")
        if r.get("pe_notes"):
            L += ["", "**Notes:**", ""] + [f"- {n}" for n in r["pe_notes"]]
    L += ["", "## Candidate IOCs (defanged; verify in context)", ""]
    any_ioc = False
    for kind, vals in r["iocs"].items():
        if not vals:
            continue
        any_ioc = True
        shown = [defang(kind, v) for v in vals[:max_iocs]]
        more = f" … (+{len(vals) - max_iocs} more in triage.json)" if len(vals) > max_iocs else ""
        L.append(f"- **{kind}** ({len(vals)}): " + "; ".join(f"`{v}`" for v in shown) + more)
    if not any_ioc:
        L.append("- none found in extracted strings (obfuscated strings need FLOSS or manual decoding)")
    L += ["", f"Strings extracted: {r['strings_count']} (first {len(r['strings_sample'])} kept in triage.json).",
          "Next: diec / floss / capa / yara, then the per-type checklist."]
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("--out", default=None, help="output directory (default: alongside the file)")
    ap.add_argument("--min-len", type=int, default=6)
    ap.add_argument("--max-strings", type=int, default=5000)
    ap.add_argument("--raw-iocs", action="store_true", help="write iocs.csv without defanging")
    a = ap.parse_args()

    path = a.file
    if not os.path.isfile(path):
        print(f"Not a file: {path}", file=sys.stderr)
        return 2
    out_dir = a.out or os.path.dirname(os.path.abspath(path))
    os.makedirs(out_dir, exist_ok=True)

    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    size = 0
    head = bytearray()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            size += len(chunk)
            md5.update(chunk); sha1.update(chunk); sha256.update(chunk)
            if len(head) < MAX_READ:
                head += chunk[: MAX_READ - len(head)]
    data = bytes(head)

    result = {
        "tool": "ffgcvs-blue-kit-team triage.py 0.1.0",
        "analysed_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "file": {
            "name": os.path.basename(path), "size": size, "type": detect_type(data[:0x9000], path),
            "md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest(),
            "entropy": round(entropy(data), 3), "truncated_for_analysis": size > MAX_READ,
        },
        "fuzzy": optional_fuzzy(data),
    }
    if data[:2] == b"MZ" and len(data) > 0x40:
        pe = parse_pe(data)
        result["pe"] = pe
        if not pe.get("error"):
            caps, notes = pe_findings(pe)
            result["pe_capabilities"], result["pe_notes"] = caps, notes

    scan = data[:STRINGS_SCAN]
    ascii_s, wide_s = extract_strings(scan, a.min_len)
    strings = ascii_s + wide_s
    result["strings_count"] = len(strings)
    result["strings_sample"] = strings[: a.max_strings]
    # ASCII IOCs come from the raw bytes; UTF-16LE strings are re-encoded so the same regexes see them
    result["iocs"] = extract_iocs([scan] + [s.encode("latin-1", errors="ignore") for s in wide_s])

    with open(os.path.join(out_dir, "triage.json"), "w") as fh:
        json.dump(result, fh, indent=2)
    md = render_md(result)
    with open(os.path.join(out_dir, "triage.md"), "w") as fh:
        fh.write(md + "\n")
    with open(os.path.join(out_dir, "iocs.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["type", "value", "context", "confidence", "first_seen"])
        for kind, vals in result["iocs"].items():
            for v in vals:
                w.writerow([kind, v if a.raw_iocs else defang(kind, v), f"string in {result['file']['sha256'][:12]}",
                            "low (unverified string)", result["analysed_utc"][:10]])
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
