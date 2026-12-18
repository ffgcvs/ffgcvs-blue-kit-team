# YARA rule guide

## Principles

- Guard first: file type magic and a size bound make rules fast and cut false positives.
- Prefer strings that are **functional** (C2 path formats, config markers, unique error messages,
  mutex formats, PDB paths, custom crypto constants, distinctive code sequences) over cosmetic ones
  that the author can trivially change (version banners, company names).
- Combine several weak indicators in the condition (`3 of ($s*)`) rather than relying on one.
- Hex patterns for code: wildcard operands that change between builds (`??`), use jumps (`[2-6]`)
  for variable gaps.
- Never include whole-file hashes as the only logic; use `hash` in `meta` for provenance.
- Name rules `<Category>_<Family or Behaviour>_<Variant>` and keep `meta` consistent.

## Template

```yara
rule MAL_Example_Loader_ConfigMarker
{
    meta:
        author      = "<your name>"
        description = "Example loader: config marker, C2 path format and XOR decode loop"
        date        = "2026-12-18"
        reference   = "cases/<sha256>/report.md"
        hash        = "<sha256 of the analysed sample>"
        tlp         = "TLP:AMBER"
        mitre       = "T1105, T1027"

    strings:
        $cfg    = "CFGv2::" ascii
        $path1  = "/api/v1/gate.php?id=" ascii wide
        $mutex  = "Global\\exmpl-" ascii wide
        $pdb    = "\\loader\\Release\\" ascii nocase
        // xor byte loop: mov al,[ecx+edx]; xor al,KEY; mov [ecx+edx],al; inc ecx; cmp ecx,LEN
        $xor    = { 8A 04 11 34 ?? 88 04 11 41 81 F9 ?? ?? 00 00 }

    condition:
        uint16(0) == 0x5A4D                 // MZ
        and uint32(uint32(0x3C)) == 0x00004550  // PE\0\0
        and filesize < 3MB
        and ( $cfg or $xor )
        and 2 of ($path1, $mutex, $pdb)
}
```

Text-based payloads (scripts, documents) skip the PE guard and use `filesize` plus several
strings, with `nocase` and `wide` where the format needs it.

## Useful modules and conditions

| Need | Example |
|---|---|
| PE imports | `import "pe"` … `pe.imports("kernel32.dll", "VirtualAllocEx")` |
| Imphash | `pe.imphash() == "…"` (cluster known builds) |
| Section characteristics | `for any s in pe.sections : ( s.name == ".rsrc" and math.entropy(s.raw_data_offset, s.raw_data_size) > 7.5 )` with `import "math"` |
| Signed by | `pe.signatures[0].subject contains "…"` (YARA 4.x `pe.signatures`) |
| .NET | `import "dotnet"` … `dotnet.guids[0] == "…"` (typelib/module GUIDs survive recompiles) |
| ELF | `uint32(0) == 0x464C457F` |
| Offsets | `$cfg at pe.overlay.offset` |

## Testing

```bash
yara -w rule.yar /dev/null                       # compiles, no warnings suppressed
yara -s -r rule.yar cases/                        # hits with matched strings
yara -r rule.yar /path/to/goodware/ | head        # must be empty or explained
```

Or with yara-python: `yara.compile(filepath="rule.yar")`. If the user has a goodware corpus
(clean Windows install, common software folder), run against it; any hit means the rule is too
loose. Report which strings matched on each sample so the rule can be tightened.

## Deployment notes

- EDRs and scanners differ in supported modules (some lack `pe.signatures`, `dotnet`, `math`);
  check before using them.
- Google SecOps and Elastic can run YARA on collected files only through specific integrations;
  for log-based platforms, translate the behavioural parts into Sigma instead.
