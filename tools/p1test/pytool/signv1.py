"""JAR v1 (META-INF) signer: MANIFEST.MF + CERT.SF + CERT.RSA (PKCS7).

Keystore: fresh random RSA-2048 key generated once via keytool (jdk4py)
into p1test.jks; password stored beside it (test key, committed for
reproducible alpha builds).  Signing itself is pure Python
(`cryptography` PKCS7SignatureBuilder, SHA-256, Binary option = no
authenticated attributes -> signature directly over CERT.SF bytes,
which Android's JarVerifier accepts).
"""

import base64
import hashlib
import os
import secrets
import subprocess

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

HERE = os.path.dirname(os.path.abspath(__file__))
KEYSTORE = os.path.join(HERE, "p1test.jks")
PASSFILE = os.path.join(HERE, "p1test.pass")
ALIAS = "p1test"


def ensure_keystore() -> str:
    if os.path.exists(KEYSTORE) and os.path.exists(PASSFILE):
        return open(PASSFILE).read().strip()
    pw = secrets.token_hex(16)
    import jdk4py
    kt = os.path.join(jdk4py.JAVA_HOME, "bin", "keytool")
    subprocess.run([
        kt, "-genkeypair", "-keystore", KEYSTORE, "-storetype", "PKCS12",
        "-alias", ALIAS, "-keyalg", "RSA", "-keysize", "2048",
        "-validity", "10950", "-storepass", pw, "-keypass", pw,
        "-dname", "CN=P1Test, OU=DirtyFragLegacy, O=Arena, "
                  "L=Istanbul, C=TR",
    ], check=True, capture_output=True)
    with open(PASSFILE, "w") as f:
        f.write(pw)
    return pw


def _mf_section(name: str, digest_b64: str) -> bytes:
    return ("Name: %s\r\nSHA-256-Digest: %s\r\n\r\n"
            % (name, digest_b64)).encode("ascii")


def sign_apk(apk_path: str) -> dict:
    pw = ensure_keystore()
    key, cert, _ = pkcs12.load_key_and_certificates(
        open(KEYSTORE, "rb").read(), pw.encode())

    import zipfile
    zf = zipfile.ZipFile(apk_path)
    entries = [(i.filename, zf.read(i.filename)) for i in zf.infolist()
               if not i.filename.startswith("META-INF/")]
    zf.close()

    mf = b"Manifest-Version: 1.0\r\nCreated-By: p1test\r\n\r\n"
    sections = []  # (name, section_bytes)
    for name, content in entries:
        d = base64.b64encode(hashlib.sha256(content).digest()).decode()
        sec = _mf_section(name, d)
        sections.append((name, sec))
        mf += sec

    sf = b"Signature-Version: 1.0\r\nCreated-By: p1test\r\n"
    sf += (b"SHA-256-Digest-Manifest: "
           + base64.b64encode(hashlib.sha256(mf).digest()) + b"\r\n\r\n")
    for name, sec in sections:
        d = base64.b64encode(hashlib.sha256(sec).digest()).decode()
        sf += _mf_section(name, d)

    der = (pkcs7.PKCS7SignatureBuilder()
           .set_data(sf)
           .add_signer(cert, key, hashes.SHA256())
           .sign(serialization.Encoding.DER,
                 [pkcs7.PKCS7Options.Binary,
                  pkcs7.PKCS7Options.NoAttributes]))

    # rewrite apk including signature files (fixed timestamps -> reproducible)
    tmp = apk_path + ".signed"
    import zipfile as zfmod

    def zi(name):
        info = zfmod.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zfmod.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        return info

    with zfmod.ZipFile(tmp, "w", zfmod.ZIP_DEFLATED) as out:
        for name, content in entries:
            out.writestr(zi(name), content)
        out.writestr(zi("META-INF/MANIFEST.MF"), mf)
        out.writestr(zi("META-INF/CERT.SF"), sf)
        out.writestr(zi("META-INF/CERT.RSA"), der)
    os.replace(tmp, apk_path)
    return {"entries": len(entries),
            "sf_bytes": len(sf), "rsa_bytes": len(der)}


if __name__ == "__main__":
    import sys
    print(sign_apk(sys.argv[1]))
