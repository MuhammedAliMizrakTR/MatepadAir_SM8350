"""Deep verification of the P1 test APK (exit 0 = all checks pass).

Checks:
  1. zip integrity + required entries
  2. DEX: magic/size/checksums, parses with androguard, expected class
     and methods present, try/catch structures exist, instruction count
  3. AXML: pyaxmlparser parse + expected manifest content + raw
     resource-map IDs
  4. v1 signature: MANIFEST.MF digests, CERT.SF digests, PKCS7
     signature over CERT.SF via openssl (if present), tamper detection
  5. native lib: ELF64 aarch64
"""

import base64
import hashlib
import io
import os
import shutil
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import axml as axml_mod

APK = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    HERE, "..", "out", "P1Test-alpha-0.1.apk")

FAILURES = []


def check(name, ok, detail=""):
    tag = "PASS" if ok else "FAIL"
    print("[%s] %s%s" % (tag, name, (" - " + detail) if detail else ""))
    if not ok:
        FAILURES.append(name)


def mf_parse(mf: bytes):
    """-> (header_bytes, [(name, section_bytes)])"""
    head, _, rest = mf.partition(b"\r\n\r\n")
    head += b"\r\n\r\n"
    sections = []
    pos = 0
    while pos < len(rest):
        nxt = rest.find(b"\r\n\r\n", pos)
        if nxt < 0:
            break
        sec = rest[pos:nxt + 4]
        name = None
        for line in sec.split(b"\r\n"):
            if line.startswith(b"Name: "):
                name = line[6:].decode()
        if name:
            sections.append((name, sec))
        pos = nxt + 4
    return head, sections


def main():
    print("== verify_apk:", os.path.abspath(APK))
    if not os.path.exists(APK):
        check("apk exists", False, APK)
        return 1

    z = zipfile.ZipFile(APK)
    bad = z.testzip()
    check("zip integrity", bad is None, bad or "")
    names = set(z.namelist())
    for req in ("AndroidManifest.xml", "classes.dex",
                "assets/p1canary", "META-INF/MANIFEST.MF",
                "META-INF/CERT.SF", "META-INF/CERT.RSA"):
        check("entry " + req, req in names)
    # lib/ entries make install ABI-dependent (INSTALL_FAILED_NO_MATCHING_ABIS)
    check("no lib/ entries (ABI-proof)",
          not any(n.startswith("lib/") for n in names))

    # ---- dex
    dex = z.read("classes.dex")
    check("dex magic", dex[:8] == b"dex\n035\x00")
    size = int.from_bytes(dex[32:36], "little")
    check("dex size field", size == len(dex), "%d/%d" % (size, len(dex)))
    import zlib
    adler = zlib.adler32(dex[12:]) & 0xFFFFFFFF
    check("dex adler32", adler == int.from_bytes(dex[8:12], "little"))
    import hashlib as hl
    sha = hl.sha1(dex[32:]).digest()
    check("dex sha1", sha == dex[12:32])

    try:
        import logging
        logging.disable(logging.CRITICAL)
        from androguard.core.dex import DEX
        d = DEX(dex)
        classes = list(d.get_classes())
        check("androguard parses dex", True, "%d classes" % len(classes))
        main_cls = [c for c in classes
                    if c.get_name() == "Lcom/matepadair/p1test/MainActivity;"]
        check("MainActivity class", len(main_cls) == 1)
        if main_cls:
            fields = list(main_cls[0].get_fields())
            fnames = sorted(f.get_name() for f in fields)
            check("3 instance fields declared",
                  fnames == ["mSb", "mTv", "mVerdict"], str(fnames))
            methods = {m.get_name(): m for m in main_cls[0].get_methods()}
            expected = ["<init>", "onCreate", "runAll", "show", "runCmd",
                        "saTest", "writeReport", "hex", "prepareBinary"]
            missing = [m for m in expected if m not in methods]
            check("expected methods", not missing, str(missing))
            total = sum(len(list(m.get_instructions()))
                        for m in methods.values())
            check("instruction count > 150", total > 150, str(total))
            for mname in ("runCmd", "saTest"):
                if mname in methods:
                    code = methods[mname].get_code()
                    tries = code.get_tries() if code else []
                    check("try/catch in " + mname, len(tries) >= 1,
                          "tries=%d" % len(tries))
    except Exception as e:
        check("androguard parses dex", False, repr(e))

    # ---- axml
    try:
        res = axml_mod.verify_axml(z.read("AndroidManifest.xml"))
        check("axml content+resource-map", all(res.values()), str(res))
    except Exception as e:
        check("axml content+resource-map", False, repr(e))

    # ---- native binary (shipped as asset, not as a native lib)
    arm = z.read("assets/p1canary")
    check("ELF64 aarch64 asset",
          arm[:4] == b"\x7fELF" and arm[4] == 2 and arm[18:20] == b"\xb7\x00")

    # ---- v1 signature
    mf = z.read("META-INF/MANIFEST.MF")
    sf = z.read("META-INF/CERT.SF")
    rsa = z.read("META-INF/CERT.RSA")

    _, sections = mf_parse(mf)
    mf_ok = True
    for name, sec in sections:
        content = z.read(name)
        d = base64.b64encode(hashlib.sha256(content).digest()).decode()
        if ("SHA-256-Digest: %s" % d).encode() not in sec:
            mf_ok = False
            print("   digest mismatch:", name)
    check("MANIFEST.MF entry digests", mf_ok and len(sections) >= 3,
          "%d sections" % len(sections))

    head, _ = mf_parse(mf)
    sf_head = sf.split(b"\r\n\r\n")[0] + b"\r\n\r\n"
    exp_mf = base64.b64encode(hashlib.sha256(mf).digest()).decode()
    check("CERT.SF manifest digest",
          ("SHA-256-Digest-Manifest: %s" % exp_mf).encode() in sf_head)

    sf_secs = mf_parse(sf)[1]
    sf_ok = True
    for name, sec in sf_secs:
        mf_sec = dict(sections).get(name)
        if mf_sec is None:
            sf_ok = False
            continue
        d = base64.b64encode(hashlib.sha256(mf_sec).digest()).decode()
        if ("SHA-256-Digest: %s" % d).encode() not in sec:
            sf_ok = False
            print("   sf digest mismatch:", name)
    check("CERT.SF section digests", sf_ok and len(sf_secs) == len(sections))

    openssl = shutil.which("openssl")
    if openssl:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p_sf = os.path.join(td, "c.sf")
            p_rsa = os.path.join(td, "c.rsa")
            open(p_sf, "wb").write(sf)
            open(p_rsa, "wb").write(rsa)
            r = subprocess.run(
                [openssl, "smime", "-verify", "-inform", "DER",
                 "-in", p_rsa, "-content", p_sf, "-noverify",
                 "-purpose", "any", "-out", os.devnull],
                capture_output=True)
            check("openssl pkcs7 verify", r.returncode == 0,
                  r.stderr.decode()[-120:].strip())
    else:
        check("openssl pkcs7 verify", False, "openssl not found")

    # tamper detection: flip one byte of classes.dex in a copy
    buf = io.BytesIO()
    with zipfile.ZipFile(APK) as src, \
            zipfile.ZipFile(buf, "w") as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "classes.dex":
                data = bytes([data[0] ^ 0xFF]) + data[1:]
            dst.writestr(item, data)
    buf.seek(0)
    with zipfile.ZipFile(buf) as tz:
        tampered = tz.read("classes.dex")
        _, tsecs = mf_parse(tz.read("META-INF/MANIFEST.MF"))
        detected = False
        for name, sec in tsecs:
            if name == "classes.dex":
                d = base64.b64encode(
                    hashlib.sha256(tampered).digest()).decode()
                if ("SHA-256-Digest: %s" % d).encode() not in sec:
                    detected = True
    check("tamper detection", detected)

    print()
    if FAILURES:
        print("FAILED: %d -> %s" % (len(FAILURES), FAILURES))
        return 1
    print("ALL APK CHECKS PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
