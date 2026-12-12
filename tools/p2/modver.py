#!/usr/bin/env python3
"""modver.py - offline .ko analyzer (DirtyFrag Legacy P2 step 1).

Extracts from an aarch64 ET_REL kernel module, read-only:

  1. .modinfo key=value pairs   -> vermagic (exact string), license, ...
  2. __versions entries         -> symbol -> CRC map (struct modversion_info
                                   = {u64 crc; char name[56]} = 64 B on arm64)
  3. UND symbols                -> imported symbols (what the module needs
                                   from the kernel - CRC cross-check list)

Why: P2 needs the VERMAGIC suffix and module_layout/common-symbol CRCs of
this exact Huawei kernel (docs/02 gates). Host-side only; never touches a
device. Vendor .ko files arrive via read-only `adb pull`.

Usage:
  python3 tools/p2/modver.py file1.ko [file2.ko ...]
  python3 tools/p2/modver.py --selftest
"""

from __future__ import annotations

import struct
import sys

# struct modversion_info { unsigned long crc; char name[MODULE_NAME_LEN]; }
# MODULE_NAME_LEN = 64 - sizeof(unsigned long) = 56 (arm64/x86_64)
MODVER_SIZE = 64
MODVER_NAME_LEN = 56


class KoError(Exception):
    pass


def _u16(b, off):
    return struct.unpack_from("<H", b, off)[0]


def _u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def _u64(b, off):
    return struct.unpack_from("<Q", b, off)[0]


def parse_ko(data: bytes) -> dict:
    """Parse ET_REL ELF64 little-endian -> findings dict."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise KoError("not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise KoError("need ELF64 little-endian (aarch64 .ko)")
    e_type = _u16(data, 16)
    e_shoff = _u64(data, 40)
    e_shentsize = _u16(data, 58)
    e_shnum = _u16(data, 60)
    e_shstrndx = _u16(data, 62)
    if e_shentsize != 64 or e_shoff == 0 or e_shnum == 0:
        raise KoError("bad section header table")

    def sh(i):
        o = e_shoff + i * e_shentsize
        return {
            "name_off": _u32(data, o),
            "type": _u32(data, o + 4),
            "offset": _u64(data, o + 24),
            "size": _u64(data, o + 32),
            "link": _u32(data, o + 40),
        }

    shstr = sh(e_shstrndx)
    shstrtab = data[shstr["offset"]:shstr["offset"] + shstr["size"]]

    def sec_name(s):
        end = shstrtab.find(b"\x00", s["name_off"])
        return shstrtab[s["name_off"]:end].decode("ascii", "replace")

    sections = {}
    for i in range(e_shnum):
        s = sh(i)
        s["name"] = sec_name(s)
        sections[s["name"]] = s

    out = {
        "e_type": e_type,
        "et_rel": e_type == 1,
        "modinfo": {},
        "vermagic": None,
        "versions": {},
        "und_symbols": [],
        "defined_symbols": [],
        "sections": sorted(n for n in sections if n),
    }

    # ---- .modinfo: NUL-separated key=value strings
    mi = sections.get(".modinfo")
    if mi:
        blob = data[mi["offset"]:mi["offset"] + mi["size"]]
        for item in blob.split(b"\x00"):
            if not item:
                continue
            if b"=" in item:
                k, v = item.split(b"=", 1)
                out["modinfo"][k.decode()] = v.decode("ascii", "replace")
        out["vermagic"] = out["modinfo"].get("vermagic")

    # ---- __versions: 64-byte {u64 crc, name[56]} records
    uv = sections.get("__versions")
    if uv:
        blob = data[uv["offset"]:uv["offset"] + uv["size"]]
        if len(blob) % MODVER_SIZE:
            raise KoError("__versions size %d not a multiple of %d"
                          % (len(blob), MODVER_SIZE))
        for i in range(0, len(blob), MODVER_SIZE):
            crc = struct.unpack_from("<Q", blob, i)[0]
            raw = blob[i + 8:i + MODVER_SIZE]
            name = raw.split(b"\x00", 1)[0].decode("ascii", "replace")
            out["versions"][name] = crc

    # ---- symbols: .symtab with .strtab (link field)
    symtab = sections.get(".symtab")
    if symtab:
        strtab = sections.get(".strtab")
        strs = (data[strtab["offset"]:strtab["offset"] + strtab["size"]]
                if strtab else b"")
        # Elf64_Sym = 24 B: st_name u32, st_info u8, st_other u8,
        #                st_shndx u16, st_value u64, st_size u64
        blob = data[symtab["offset"]:symtab["offset"] + symtab["size"]]
        for i in range(0, len(blob), 24):
            st = blob[i:i + 24]
            if len(st) < 24:
                break
            st_name, st_info, _other, st_shndx = struct.unpack_from(
                "<IBBH", st, 0)
            end = strs.find(b"\x00", st_name)
            name = strs[st_name:end].decode("ascii", "replace")
            if not name:
                continue
            bind = st_info >> 4
            if st_shndx == 0:  # SHN_UNDEF
                out["und_symbols"].append(name)
            elif bind in (0, 1, 2):  # NOTYPE/OBJECT/FUNC
                out["defined_symbols"].append(name)

    return out


def format_report(path: str, r: dict) -> str:
    lines = ["=== %s ===" % path]
    lines.append("ET_REL (kernel module): %s" % r["et_rel"])
    lines.append("sections: %s" % ", ".join(r["sections"]))
    if r["vermagic"]:
        lines.append("vermagic: %s" % r["vermagic"])
    else:
        lines.append("vermagic: <no .modinfo>")
    for k in sorted(r["modinfo"]):
        if k != "vermagic":
            lines.append("modinfo %s = %s" % (k, r["modinfo"][k]))
    lines.append("__versions: %d entries" % len(r["versions"]))
    for name in sorted(r["versions"]):
        lines.append("  crc %016x  %s" % (r["versions"][name], name))
    lines.append("UND (%d): %s" % (len(r["und_symbols"]),
                                   ", ".join(sorted(r["und_symbols"])) or "-"))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# selftest: build a synthetic minimal ET_REL ELF64 with .modinfo +
# __versions + .symtab/.strtab/.shstrtab and assert exact extraction.
def _build_synthetic_ko() -> bytes:
    # section contents
    modinfo = (b"vermagic=5.4.86-qgki-g34d3f879d760-dirty SMP preempt "
               b"mod_unload aarch64\0"
               b"license=GPL\0name=dfroot\0")
    versions = b""
    for crc, name in [(0x1122334455667788, b"module_layout"),
                      (0xAABBCCDDEEFF0011, b"kprobe_lookup_name"),
                      (0x0102030405060708, b"call_usermodehelper")]:
        versions += struct.pack("<Q", crc) + name \
            + b"\x00" * (MODVER_NAME_LEN - len(name))
    # symtab: [null, UND import, defined func]
    strtab = b"\x00kprobe_lookup_name\x00dfroot_init\x00"
    symtab = (b"\x00" * 24
              + struct.pack("<IBBHQQ", strtab.index(b"kprobe_lookup_name"),
                            0x10, 0, 0, 0, 0)
              + struct.pack("<IBBHQQ", strtab.index(b"dfroot_init"),
                            0x12, 0, 1, 0, 0))
    names = [b"", b".modinfo", b"__versions", b".symtab", b".strtab",
             b".shstrtab"]
    shstrtab = b""
    noff = []
    for n in names:
        noff.append(len(shstrtab))
        shstrtab += n + b"\x00"

    # layout: ehdr(64) | data... | shdrs(6*64)
    blobs = [modinfo, versions, symtab, strtab, shstrtab]
    # compute offsets after ELF header
    off = 64
    offs = []
    for b in blobs:
        offs.append(off)
        off += len(b)
    shoff = off

    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2   # 64-bit
    ehdr[5] = 1   # LE
    ehdr[6] = 1
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16,
                     1,        # e_type = ET_REL
                     183,      # e_machine = EM_AARCH64
                     1,        # e_version
                     0,        # e_entry
                     0,        # e_phoff
                     shoff,    # e_shoff
                     0,        # e_flags
                     64,       # e_ehsize
                     0,        # e_phentsize
                     0,        # e_phnum
                     64,       # e_shentsize
                     6,        # e_shnum
                     5)        # e_shstrndx

    def shdr(name_off, stype, offset, size, link=0):
        return struct.pack("<IIQQQQIIQQ", name_off, stype, 0, 0, offset,
                           size, link, 0, 1, 0)

    shdrs = b"".join([
        shdr(0, 0, 0, 0),
        shdr(noff[1], 1, offs[0], len(modinfo)),          # SHT_PROGBITS
        shdr(noff[2], 1, offs[1], len(versions)),         # SHT_PROGBITS
        shdr(noff[3], 2, offs[2], len(symtab), link=4),   # SHT_SYMTAB -> strtab
        shdr(noff[4], 3, offs[3], len(strtab)),           # SHT_STRTAB
        shdr(noff[5], 3, offs[4], len(shstrtab)),         # SHT_STRTAB
    ])
    return bytes(ehdr) + b"".join(blobs) + shdrs


def selftest() -> int:
    fails = 0

    def check(cond, msg):
        nonlocal fails
        print("[%s] %s" % ("PASS" if cond else "FAIL", msg))
        if not cond:
            fails += 1

    ko = _build_synthetic_ko()
    try:
        r = parse_ko(ko)
    except KoError as e:
        print("parse failed: %s" % e)
        return 1
    check(r["et_rel"], "ET_REL detected")
    check(r["vermagic"] is not None
          and r["vermagic"].startswith("5.4.86-qgki-g34d3f879d760-dirty"),
          "vermagic exact string")
    check(r["modinfo"].get("license") == "GPL", "modinfo license")
    check(len(r["versions"]) == 3, "3 __versions entries")
    check(r["versions"].get("module_layout") == 0x1122334455667788,
          "module_layout CRC exact")
    check(r["versions"].get("call_usermodehelper") == 0x0102030405060708,
          "call_usermodehelper CRC exact")
    check("kprobe_lookup_name" in r["und_symbols"], "UND import listed")
    check("dfroot_init" in r["defined_symbols"], "defined symbol listed")
    # real-world non-ko file must fail cleanly
    try:
        parse_ko(b"not an elf at all")
        check(False, "non-ELF rejected")
    except KoError:
        check(True, "non-ELF rejected")
    print("SELFTEST %s" % ("PASS" if fails == 0 else "FAIL(%d)" % fails))
    return fails


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[1] == "--selftest":
        return selftest()
    rc = 0
    for path in argv[1:]:
        try:
            with open(path, "rb") as f:
                data = f.read()
            print(format_report(path, parse_ko(data)))
        except (OSError, KoError) as e:
            print("ERROR %s: %s" % (path, e))
            rc = 1
        print()
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
