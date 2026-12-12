"""Binary AndroidManifest.xml (AXML) writer for the P1 test app.

Attribute resource IDs verified against AOSP aapt2 DumpManifest.cpp and
real `aapt dump xmltree` outputs:
  label=0x01010001 name=0x01010003 exported=0x01010010
  versionCode=0x0101021b versionName=0x0101021c
  minSdkVersion=0x0101020c targetSdkVersion=0x01010270
"""

import struct

NS_URI = "http://schemas.android.com/apk/res/android"
ANDROID = "android"

# resource-name strings MUST come first in the pool; resource map covers
# indices 0..len-1 positionally.
RES_ATTRS = [
    ("label", 0x01010001),
    ("name", 0x01010003),
    ("exported", 0x01010010),
    ("versionCode", 0x0101021b),
    ("versionName", 0x0101021c),
    ("minSdkVersion", 0x0101020c),
    ("targetSdkVersion", 0x01010270),
]

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_BOOLEAN = 0x12

PKG = "com.matepadair.p1test"
ACTIVITY = PKG + ".MainActivity"
LABEL = "P1 Test Alpha"
VERSION_NAME = "0.1.0-alpha"


def _uleb8(v: int) -> bytes:
    # AXML UTF-8 string lengths use uleb8 (values < 128 for our strings)
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _utf16_len(s: str) -> int:
    return sum(2 if ord(c) > 0xFFFF else 1 for c in s)


def build_manifest() -> bytes:
    # ---------------- string pool
    pool = [n for n, _ in RES_ATTRS] + [
        NS_URI, ANDROID,
        "manifest", "package", PKG,
        # INTERNET izni ZORUNLU: Android'de izinsiz socket() -> EPERM
        # (CONFIG_ANDROID_PARANOID_NETWORK, AID_INET) - IpSecManager
        # openUdpEncapsulationSocket da socket acar
        "uses-permission", "android.permission.INTERNET",
        "uses-sdk", "minSdkVersion", "targetSdkVersion",
        "application", LABEL,
        "activity", ACTIVITY,
        "intent-filter", "action", "android.intent.action.MAIN",
        "category", "android.intent.category.LAUNCHER",
        VERSION_NAME,
    ]
    idx = {s: i for i, s in enumerate(pool)}

    str_data = bytearray()
    offsets = []
    for s in pool:
        offsets.append(len(str_data))
        b = s.encode("utf-8")
        str_data += _uleb8(_utf16_len(s))
        str_data += _uleb8(len(b))
        str_data += b + b"\x00"

    # string data must leave the whole pool chunk 4-byte aligned
    # (StringBlock rejects unaligned pools)
    while len(str_data) % 4:
        str_data += b"\x00"

    n = len(pool)
    pool_header_size = 28
    strings_start = pool_header_size + 4 * n
    pool_size = strings_start + len(str_data)
    pool_chunk = bytearray()
    pool_chunk += struct.pack("<HH", 0x0001, pool_header_size)
    pool_chunk += struct.pack("<IIII", pool_size, n, 0, 0x100)
    pool_chunk += struct.pack("<II", strings_start, 0)
    for o in offsets:
        pool_chunk += struct.pack("<I", o)
    pool_chunk += str_data

    # ---------------- resource map (covers first len(RES_ATTRS) strings)
    res_map = bytearray()
    res_map += struct.pack("<HH", 0x0180, 8)
    res_map += struct.pack("<I", 8 + 4 * len(RES_ATTRS))
    for _, rid in RES_ATTRS:
        res_map += struct.pack("<I", rid)

    # ---------------- helpers for xml nodes
    def node(ntype, body: bytes) -> bytes:
        size = 16 + len(body)
        return struct.pack("<HHII", ntype, 16, size, 1) + \
            struct.pack("<I", 0xFFFFFFFF) + body

    def attr(ns, name, raw, dtype, data) -> bytes:
        # ResXMLTree_attribute: ns u32, name u32, rawValue u32,
        # Res_value { size u16=8, res0 u8, dataType u8, data u32 } = 20 bytes
        return struct.pack("<IIIHBBI", ns, name, raw, 8, 0, dtype, data)

    NO_NS = 0xFFFFFFFF
    NO_RES = 0xFFFFFFFF
    uri = idx[NS_URI]
    android = idx[ANDROID]

    def start_el(name, attrs) -> bytes:
        # attrs: list of attr(...) results
        body = struct.pack("<II", NO_NS, idx[name])
        body += struct.pack("<HHHHHH", 20, 20, len(attrs), 0, 0, 0)
        body += b"".join(attrs)
        return node(0x0102, body)

    def end_el(name) -> bytes:
        return node(0x0103, struct.pack("<II", NO_NS, idx[name]))

    A = attr  # shorthand

    xml = bytearray()
    # start namespace
    xml += node(0x0100, struct.pack("<II", idx[ANDROID], uri))

    # <manifest package=... versionCode=... versionName=...>
    xml += start_el("manifest", [
        A(NO_NS, idx["package"], idx[PKG], TYPE_STRING, idx[PKG]),
        A(uri, idx["versionCode"], NO_RES, TYPE_INT_DEC, 1),
        A(uri, idx["versionName"], idx[VERSION_NAME], TYPE_STRING,
          idx[VERSION_NAME]),
    ])
    # <uses-permission android:name="android.permission.INTERNET"/>
    xml += start_el("uses-permission", [
        A(uri, idx["name"], idx["android.permission.INTERNET"], TYPE_STRING,
          idx["android.permission.INTERNET"]),
    ])
    xml += end_el("uses-permission")

    # <uses-sdk minSdk=28 targetSdk=28/>
    xml += start_el("uses-sdk", [
        A(uri, idx["minSdkVersion"], NO_RES, TYPE_INT_DEC, 28),
        A(uri, idx["targetSdkVersion"], NO_RES, TYPE_INT_DEC, 28),
    ])
    xml += end_el("uses-sdk")

    # <application label=...>
    xml += start_el("application", [
        A(uri, idx["label"], idx[LABEL], TYPE_STRING, idx[LABEL]),
    ])
    # <activity name=... exported=true>
    xml += start_el("activity", [
        A(uri, idx["name"], idx[ACTIVITY], TYPE_STRING, idx[ACTIVITY]),
        A(uri, idx["exported"], NO_RES, TYPE_INT_BOOLEAN, 0xFFFFFFFF),
    ])
    xml += start_el("intent-filter", [])
    xml += start_el("action", [
        A(uri, idx["name"], idx["android.intent.action.MAIN"], TYPE_STRING,
          idx["android.intent.action.MAIN"]),
    ])
    xml += end_el("action")
    xml += start_el("category", [
        A(uri, idx["name"], idx["android.intent.category.LAUNCHER"],
          TYPE_STRING, idx["android.intent.category.LAUNCHER"]),
    ])
    xml += end_el("category")
    xml += end_el("intent-filter")
    xml += end_el("activity")
    xml += end_el("application")
    xml += end_el("manifest")

    # end namespace
    xml += node(0x0101, struct.pack("<II", idx[ANDROID], uri))

    # ---------------- file header + assembly
    total = 8 + len(pool_chunk) + len(res_map) + len(xml)
    out = struct.pack("<HHI", 0x0003, 8, total)
    out += bytes(pool_chunk) + bytes(res_map) + bytes(xml)
    assert len(out) == total
    return out


def verify_axml(data: bytes) -> dict:
    """Parse with pyaxmlparser + raw resource-map check. Returns findings."""
    from pyaxmlparser.axmlprinter import AXMLPrinter
    ax = AXMLPrinter(data)
    if not ax.is_valid:
        raise AssertionError("AXMLPrinter: not valid")
    xml = ax.get_xml()
    if isinstance(xml, bytes):
        xml = xml.decode("utf-8", "replace")
    checks = {
        "package": PKG in xml,
        "activity": ACTIVITY in xml,
        "main_action": "android.intent.action.MAIN" in xml,
        "launcher": "android.intent.category.LAUNCHER" in xml,
        "version": VERSION_NAME in xml,
        "min_sdk": 'minSdkVersion="28"' in xml or "28" in xml,
        # INTERNET izni yoksa socket() -> EPERM (SA testi SA_HATA verir)
        "internet_permission": ("uses-permission" in xml
                                and "android.permission.INTERNET" in xml),
    }
    # raw resource map values
    # find 0x0180 chunk
    off = 8
    found_map = None
    while off + 8 <= len(data):
        t, hs, size = struct.unpack_from("<HHI", data, off)
        if t == 0x0180:
            found_map = list(struct.unpack_from(
                "<%dI" % ((size - 8) // 4), data, off + 8))
            break
        if size == 0:
            break
        off += size
    expected = [rid for _, rid in RES_ATTRS]
    checks["resource_map"] = found_map == expected
    if not all(checks.values()):
        raise AssertionError("AXML checks failed: %r (map=%r)"
                             % (checks, found_map))
    return checks
