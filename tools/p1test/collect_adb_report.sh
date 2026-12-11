#!/usr/bin/env bash
# Collect the P1 device report over USB debugging (adb).
# Usage:  tools/p1test/collect_adb_report.sh [output.txt]
# Read-only except pushing the p1canary binary to /data/local/tmp.
set -u
cd "$(dirname "$0")/../.." || exit 1

OUT="${1:-reports/p1test-device-report.txt}"
mkdir -p "$(dirname "$OUT")"
ADB="${ADB:-adb}"
PKG="com.matepadair.p1test"

exec > "$OUT" 2>&1
echo "== DirtyFrag Legacy P1 device report =="
echo "== generated: $(date -u +%FT%TZ)"
echo "== host: $(uname -srm)"
echo
echo "== [0] adb devices =="
"$ADB" devices -l

echo
echo "== [1] device properties =="
"$ADB" shell "getprop ro.product.model; getprop ro.product.device; getprop ro.build.version.release; getprop ro.build.version.sdk; getprop ro.build.display.id" < /dev/null

echo
echo "== [2] kernel =="
"$ADB" shell "uname -a" < /dev/null
"$ADB" shell "cat /proc/version" < /dev/null

echo
echo "== [3] p1canary push + info + selftest + stress =="
"$ADB" push tools/p1canary/p1canary-arm64 /data/local/tmp/p1canary < /dev/null
"$ADB" shell "chmod 755 /data/local/tmp/p1canary && /data/local/tmp/p1canary info" < /dev/null
"$ADB" shell "/data/local/tmp/p1canary --selftest" < /dev/null
"$ADB" shell "/data/local/tmp/p1canary --stress 20000" < /dev/null

echo
echo "== [4] test app presence =="
"$ADB" shell "pm path $PKG" < /dev/null
"$ADB" shell "dumpsys package $PKG | head -40" < /dev/null

echo
echo "== [5] pull app report (after launching the app once) =="
"$ADB" pull "/sdcard/Android/data/$PKG/files/p1-test-report.txt" /tmp/p1-test-report.txt < /dev/null \
  && cat /tmp/p1-test-report.txt \
  || echo "(report not found - open the P1 Test app first, then rerun)"

echo
echo "== [6] logcat P1TEST =="
"$ADB" logcat -d -s P1TEST: *:S < /dev/null || true

echo
echo "== [7] dfcanary legacy probe (optional) =="
"$ADB" push tools/dfcanary/dfcanary-arm64 /data/local/tmp/dfcanary < /dev/null
"$ADB" shell "chmod 755 /data/local/tmp/dfcanary && timeout 30 /data/local/tmp/dfcanary info" < /dev/null || true

echo
echo "== done =="
echo "report saved: $OUT"
