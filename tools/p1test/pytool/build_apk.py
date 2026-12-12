"""Build the P1 test APK: binary manifest + DEX + assets/p1canary, v1 signed.

Output: tools/p1test/out/P1Test-alpha-0.1.apk

The arm64 binary ships as an ASSET (never under lib/): install can then
never fail with INSTALL_FAILED_NO_MATCHING_ABIS, and prepareBinary()
copies it into filesDir (app_data_file - SELinux execute_no_trans is
allowed there) and chmod +x before execution.
"""

import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import axml
import appdef
import signv1

REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
ARM64 = os.path.join(REPO, "tools", "p1canary", "p1canary-arm64")
OUT_DIR = os.path.join(HERE, "..", "out")
APK = os.path.join(OUT_DIR, "P1Test-alpha-0.1.apk")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)

    dex = appdef.build_dex()
    assert dex[:8] == b"dex\n035\x00", "dex hdr"
    assert len(dex) == int.from_bytes(dex[32:36], "little"), "dex size field"

    manifest = axml.build_manifest()
    assert manifest[:4] == b"\x03\x00\x08\x00", "axml hdr"

    arm = open(ARM64, "rb").read()
    assert arm[:4] == b"\x7fELF" and arm[18:20] == b"\xb7\x00", \
        "arm64 ELF expected (e_machine=183)"

    def zi(name):
        # fixed timestamp -> byte-reproducible builds
        info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        return info

    with zipfile.ZipFile(APK, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zi("AndroidManifest.xml"), manifest)
        z.writestr(zi("classes.dex"), dex)
        z.writestr(zi("assets/p1canary"), arm)

    info = signv1.sign_apk(APK)

    size = os.path.getsize(APK)
    print("APK: %s (%d bytes)" % (APK, size))
    print("  dex=%d manifest=%d arm64=%d signed=%d entries"
          % (len(dex), len(manifest), len(arm), info["entries"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
