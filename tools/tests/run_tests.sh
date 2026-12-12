#!/usr/bin/env bash
# DirtyFrag Legacy - full offline test suite (no device required).
# Usage: tools/tests/run_tests.sh
# Exit code 0 = every test passed.  Report: reports/host-test-report.txt
set -u
cd "$(dirname "$0")/../.." || exit 1

REPORT_DIR="reports"
mkdir -p "$REPORT_DIR"
REPORT="$REPORT_DIR/host-test-report.txt"
: > "$REPORT"

PASS=0
FAIL=0
FAILED_NAMES=()

log() { printf '%s\n' "$*" | tee -a "$REPORT"; }

run_test() {
  name="$1"; shift
  log ""
  log "=== $name ==="
  if "$@" >>"$REPORT" 2>&1; then
    log "[PASS] $name"
    PASS=$((PASS+1))
  else
    log "[FAIL] $name"
    FAIL=$((FAIL+1))
    FAILED_NAMES+=("$name")
  fi
}

# ---------- individual checks ----------
t01_ascii() {
  bad=0
  for f in tools/probe.ps1 tools/probe.bat; do
    if LC_ALL=C grep -n '[^ -~\t\r]' "$f" >/dev/null; then
      echo "non-ASCII bytes in $f:"
      LC_ALL=C grep -n '[^ -~\t\r]' "$f" | head -3
      bad=1
    fi
  done
  [ "$bad" -eq 0 ]
}

t02_shell_syntax() {
  rc=0
  for f in tools/probe.sh tools/dfcanary/push_and_run.sh \
           tools/dfcanary/build.sh tools/p1canary/build.sh \
           tools/p1test/collect_adb_report.sh tools/tests/run_tests.sh; do
    bash -n "$f" || rc=1
    sh -n "$f" 2>/dev/null || true   # dash may flag bashisms; bash -n is authoritative
  done
  return $rc
}

t03_probe_ps1_static() {
  # PowerShell is unavailable on Linux; static sanity instead.
  grep -q 'K\. CAP SINIRLARI' tools/probe.ps1 || { echo "missing section K"; return 1; }
  grep -q 'Start-Process' tools/probe.ps1 || { echo "Start-Process exec model missing"; return 1; }
  grep -q '/dev/null' tools/probe.ps1 || { echo "stdin-EOF wrap missing"; return 1; }
  ! grep -qE '^\s*& cmd /c' tools/probe.ps1 || { echo "nested cmd /c back"; return 1; }
  return 0
}

t04_p1canary_build() {
  ( cd tools/p1canary && gcc -O2 -Wall -Wextra -Werror -o p1canary p1canary.c )
}

t05_p1canary_selftest() {
  tools/p1canary/p1canary --selftest | tee -a "$REPORT" | grep -q "SELFTEST PASS"
}

t06_p1canary_stress() {
  tools/p1canary/p1canary --stress 50000 | tee -a "$REPORT" | grep -q "STRESS PASS"
}

t07_zig_arm64() {
  ( cd tools/p1canary && python3 -m ziglang build -Dtarget=aarch64-linux-musl \
      --prefix /tmp/zigout-p1 2>/dev/null || \
    python3 -m ziglang cc -target aarch64-linux-musl -O2 -o /tmp/p1-arm64 p1canary.c )
  [ -s /tmp/p1-arm64 ] || return 1
  # ELF64 little-endian aarch64 (e_machine = 183 = 0xb7)
  python3 - <<'PY'
import sys
b = open('/tmp/p1-arm64','rb').read(20)
ok = b[:4]==b'\x7fELF' and b[4]==2 and b[5]==1 and b[18:20]==b'\xb7\x00'
print('arm64 ELF:', ok)
sys.exit(0 if ok else 1)
PY
}

t08_dfcanary() {
  ( cd tools/dfcanary && gcc -O2 -Wall -o dfcanary dfcanary.c ) || return 1
  out="$(timeout 20 tools/dfcanary/dfcanary info 2>&1 || true)"
  echo "$out"
  echo "$out" | grep -q "proc_config_gz" || { echo "config probe missing"; return 1; }
  echo "$out" | grep -q "PASS" || { echo "no PASS lines"; return 1; }
  # dfcanary must exercise the XFRM/crypto gates (host shows FAIL - expected)
  echo "$out" | grep -qiE "xfrm|alg_"
}

t09_dex_smoke() {
  python3 tools/p1test/pytool/smoke_test.py 2>&1 | grep -q "ROUNDTRIP OK"
}

t10_apk_build_verify() {
  python3 tools/p1test/pytool/build_apk.py || return 1
  python3 tools/p1test/pytool/verify_apk.py
}

t11_apk_reproducible() {
  # rebuilding must yield a structurally identical APK (same entry digests)
  a1="$(sha256sum tools/p1test/out/P1Test-alpha-0.1.apk | cut -d' ' -f1)"
  python3 tools/p1test/pytool/build_apk.py >/dev/null || return 1
  a2="$(sha256sum tools/p1test/out/P1Test-alpha-0.1.apk | cut -d' ' -f1)"
  echo "build1=$a1"
  echo "build2=$a2"
  # v1 signature embeds no timestamp by default -> byte-identical expected
  [ "$a1" = "$a2" ]
}

t12_modver_selftest() {
  # P2 step-1 .ko analyzer: synthetic ET_REL parse (vermagic/__versions/UND)
  python3 tools/p2/modver.py --selftest
}

# ---------- run ----------
log "DirtyFrag Legacy host test suite"
log "date: $(date -u +%FT%TZ)"
log "host: $(uname -srm)"

run_test "T01 ASCII sweep (ps1/bat)"        t01_ascii
run_test "T02 shell syntax (bash -n)"        t02_shell_syntax
run_test "T03 probe.ps1 static checks"       t03_probe_ps1_static
run_test "T04 p1canary gcc -Werror build"    t04_p1canary_build
run_test "T05 p1canary selftest"             t05_p1canary_selftest
run_test "T06 p1canary stress 50k"           t06_p1canary_stress
run_test "T07 zig arm64 cross-build + ELF"   t07_zig_arm64
run_test "T08 dfcanary build + info probe"   t08_dfcanary
run_test "T09 DEX smoke roundtrip"           t09_dex_smoke
run_test "T10 APK build + deep verify"       t10_apk_build_verify
run_test "T11 APK byte-reproducible"         t11_apk_reproducible
run_test "T12 modver .ko selftest"           t12_modver_selftest

log ""
log "================================"
log "RESULT: $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then
  log "failed: ${FAILED_NAMES[*]}"
  exit 1
fi
log "ALL TESTS PASS"
log "APK: tools/p1test/out/P1Test-alpha-0.1.apk"
exit 0
