#!/usr/bin/env bash
# dfcanary'yı cihaza itip info + xfrm modlarını çalıştır, raporu reports/ altına yaz.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
ADB="${ADB:-adb}"
[ -n "${1:-}" ] && ADB="$ADB -s $1"

[ -x "$HERE/dfcanary" ] || { echo "Önce build.sh çalıştır"; exit 1; }

OUT="$ROOT/reports/dfcanary-$(date +%Y%m%d-%H%M%S).txt"
mkdir -p "$ROOT/reports"

echo "Cihaza itiliyor..."
$ADB push "$HERE/dfcanary" /data/local/tmp/dfcanary >/dev/null
$ADB shell chmod 755 /data/local/tmp/dfcanary

{
  echo "══ dfcanary $(date -Is) ══"
  echo "── info ──"
  $ADB shell /data/local/tmp/dfcanary info || true
  echo ""
  echo "── xfrm (izole netns) ──"
  $ADB shell /data/local/tmp/dfcanary xfrm || true
  echo ""
  echo "── dmesg son satırları (xfrm sonrası) ──"
  $ADB shell "dmesg | tail -15" || true
} | tee "$OUT"

echo ""
echo "Rapor: $OUT"
