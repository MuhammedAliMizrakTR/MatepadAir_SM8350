#!/usr/bin/env bash
# probe.sh — DBY2-W09 / DirtyFrag Legacy P0 cihaz provası (host tarafı, adb)
#
# Kullanım:
#   tools/probe.sh              # bağlı cihaza çalıştır, raporu reports/ altına yaz
#   tools/probe.sh <cihaz-serial>   # çoklu cihazda hedef seç
#
# Güvenlik: yalnızca OKUMA yapar. Cihaza hiçbir dosya yazmaz, hiçbir servise
# dokunmaz. Çıktı reports/probe-<zaman>.txt dosyasına kaydedilir (git'e alınmaz).

set -uo pipefail

ADB="${ADB:-adb}"
SERIAL="${1:-}"
OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/reports"
OUT="$OUT_DIR/probe-$(date +%Y%m%d-%H%M%S).txt"
mkdir -p "$OUT_DIR"

[ -n "$SERIAL" ] && ADB="$ADB -s $SERIAL"

say()  { printf '%s\n' "$*" | tee -a "$OUT"; }
sec()  { say ""; say "════════ $* ════════"; }
run()  { # cihaz komutu çalıştır, çıktıyı rapora ekle; hataları yut
  say "\$ $*"
  $ADB shell "$@" </dev/null 2>&1 | sed 's/\r$//' | tee -a "$OUT" || true
  say ""
}
grab() { # getprop kısayolu
  $ADB shell getprop "$1" </dev/null 2>&1 | sed 's/\r$//' | head -1
}

say "══ DirtyFrag Legacy P0 — Cihaz Provası ══"
say "Tarih: $(date -Is)"
say "Host:  $(uname -a)"

if ! $ADB get-state >/dev/null 2>&1; then
  echo "HATA: Cihaz bağlı değil (adb get-state başarısız). USB hata ayıklama açık mı?" >&2
  exit 1
fi

# ───────────────────────── A. Kimlik ─────────────────────────
sec "A. CİHAZ KİMLİĞİ"
for p in ro.product.model ro.product.name ro.product.device \
         ro.build.display.id ro.build.version.incremental \
         ro.build.version.release ro.build.version.sdk \
         ro.build.version.security_patch ro.build.fingerprint \
         ro.build.type ro.build.tags ro.debuggable \
         ro.boot.flash.locked ro.boot.verifiedbootstate ro.boot.vbmeta.device_state \
         ro.crypto.state ro.bootmode; do
  say "$p = $(grab "$p")"
done
run uname -a
run cat /proc/version

# ───────────────────────── B. SELinux ─────────────────────────
sec "B. SELINUX / GÜVENLİK DURUMU"
run getenforce
run cat /sys/fs/selinux/enforce
run cat /sys/fs/selinux/policyvers
run getprop ro.boot.selinux

# ───────────────────────── C. Çekirdek Config ─────────────────────────
sec "C. ÇEKİRDEK CONFIG (/proc/config.gz)"
run ls -l /proc/config.gz
if $ADB shell "test -f /proc/config.gz" </dev/null 2>/dev/null; then
  say "--- anahtar config anahtarları ---"
  $ADB shell "zcat /proc/config.gz 2>/dev/null || gunzip -c /proc/config.gz" </dev/null 2>/dev/null \
    | grep -E '^CONFIG_(INET_ESP|INET6_ESP|XFRM|XFRM_USER|XFRM_INTERFACE|INET_IPSEC|USER_NS|USER_NS_UNPRIVILEGED|CRYPTO_AUTHENC|CRYPTO_ECHAINIV|CRYPTO_AES|CRYPTO_CBC|CRYPTO_USER_API_AEAD|CRYPTO_USER_API_HASH|CRYPTO_GCM|AF_RXRPC|RXRPC|KPROBES|KALLSYMS|KALLSYMS_ALL|MODULES|MODULE_SIG|MODULE_SIG_FORCE|MODULE_FORCE_LOAD|MODVERSIONS|IKCONFIG|IKCONFIG_PROC|CFI|CFI_CLANG|CFI_PERMISSIVE|SHADOW_CALL_STACK|FUTEX|FUTEX_PI|SECURITY_SELINUX|SECURITY_SELINUX_DEVELOP|DEBUG_INFO|KASLR|RANDOMIZE_BASE|STRICT_KERNEL_RWX|IO_URING|BPF_SYSCALL|UNPRIVILEGED_BPF_DISABLED)=' \
    | sort | tee -a "$OUT"
  say "(boş çıktı = /proc/config.gz yok veya anahtarlar bulunamadı)"
else
  say "UYARI: /proc/config.gz yok — IKCONFIG_PROC kapalı olabilir. Vendor .ko'lardan vermagic okunacak (Bölüm F)."
fi

# ───────────────────────── D. Semboller / kallsyms ─────────────────────────
sec "D. KALLSYMS / SÜREÇ KAPILARI"
run cat /proc/sys/kernel/kptr_restrict
run cat /proc/sys/kernel/dmesg_restrict
run cat /proc/sys/kernel/modules_disabled
run cat /proc/sys/user/max_user_namespaces
run cat /proc/sys/kernel/unprivileged_userns_clone
say "--- /proc/kallsyms ilk 3 satır (000000... = adresler kapalı) ---"
run head -3 /proc/kallsyms
say "--- hedef semboller (adres + varlık) ---"
run sh -c "grep -E ' (kallsyms_lookup_name|selinux_state|call_usermodehelper_setup|invalidate_inode_pages2|aarch64_insn_patch_text|esp_input|esp6_input|__xfrm_input)$' /proc/kallsyms"
say "--- modül parametreleri ---"
run ls /sys/module/module/parameters
run cat /sys/module/module/parameters/sig_enforce

# ───────────────────────── E. Modül altyapısı ─────────────────────────
sec "E. MODÜL ALTYAPISI (LKM stratejisi için)"
run ls /vendor/lib/modules
run ls /system/lib/modules
say "--- ilk vendor .ko'dan vermagic (P2 hammaddesi) ---"
run sh -c 'f=$(ls /vendor/lib/modules/*.ko 2>/dev/null | head -1); echo "dosya: $f"; [ -n "$f" ] && grep -ao "vermagic=[^[:cntrl:]]*" "$f" | head -1'
say "--- vendor .ko'lardaki __versions boyutu / module_layout CRC (host parse gerekir; ham hex) ---"
run sh -c 'f=$(ls /vendor/lib/modules/*.ko 2>/dev/null | head -1); [ -n "$f" ] && strings "$f" | grep -m1 module_layout'
run cat /proc/modules

# ───────────────────────── F. XFRM / ESP / crypto modülleri ─────────────────────────
sec "F. XFRM / ESP / CRYPTO MODÜLLERİ"
run sh -c 'for m in esp4 esp6 xfrm4_tunnel xfrm_user authenc echainiv cbc aes algif_aead algif_hash af_alg rxrpc af_rxrpc; do if [ -d /sys/module/$m ]; then echo "$m: YÜKLÜ"; else echo "$m: -"; fi; done'
run ls /proc/net/xfrm_stat
run cat /proc/net/pfkey

# ───────────────────────── G. Framework / zincir hedefleri ─────────────────────────
sec "G. FRAMEWORK / ZİNCİR HEDEFLERİ"
run sh -c "service check ipsec; service check connectivity 2>/dev/null | head -1"
run sh -c "dumpsys -l 2>/dev/null | grep -i -E 'ipsec|xfrm' || true"
run sh -c "ls -l /apex/com.android.runtime/bin/crash_dump64 2>/dev/null || echo 'crash_dump64 YOK'"
run sh -c "ls /apex/com.android.runtime/bin/ 2>/dev/null | head -30"
say "--- olası hook hedefleri (vendor .so'lar) ---"
run sh -c "ls /vendor/lib64/*.so 2>/dev/null | head -40"
run sh -c "ls /system/lib64/libc++.so /apex/com.android.runtime/lib64/libc++.so 2>/dev/null"
say "--- kurulu SU manager'ları ---"
run sh -c "pm list packages 2>/dev/null | grep -i -E 'ksu|kernelsu|apatch|magisk|df.root|dirtyfrag' || echo 'yok'"
say "--- shizuku / wireless debugging altyapısı ---"
run sh -c "pm list packages 2>/dev/null | grep -i shizuku || echo 'shizuku yok'"

# ───────────────────────── H. Namespace / yetki testleri ─────────────────────────
sec "H. NAMESPACE / YETKİ TESTLERİ (shell)"
run id
run sh -c "command -v unshare && unshare --help 2>&1 | head -3 || echo 'toybox unshare yok'"
run sh -c "unshare -U -n true 2>&1 && echo 'USERNS+NETNS: PASS' || echo 'USERNS+NETNS: FAIL (native dfcanary ile tekrar dene)'"
run sh -c "cat /proc/self/status | grep -E 'CapEff|CapBnd|Seccomp'"

# ───────────────────────── I. Erişim / hata ayıklama ─────────────────────────
sec "I. ERİŞİM / DEBUG KAPILARI"
run sh -c "dmesg 2>&1 | head -5"
run sh -c "ls -l /dev/kmsg 2>/dev/null"
run sh -c "logcat -d -t 20 2>&1 | head -25"
say "--- adb root denemesi (ro.debuggable=1 ise çalışır) ---"
$ADB root </dev/null 2>&1 | tee -a "$OUT" || true
$ADB wait-for-device </dev/null 2>&1 || true

# ───────────────────────── J. Depolama / yedek uyarısı ─────────────────────────
sec "J. DEPOLAMA / YEDEK DURUMU"
run df -h /data /storage
say "⚠️  HATIRLATMA: Exploit denemesinden ÖNCE HiSuite yedeği alın. Brick riski var."

say ""
say "══ PROVA BİTTİ ══"
say "Rapor: $OUT"
say "Sıradaki adım: tools/dfcanary/build.sh && tools/dfcanary/push_and_run.sh"
