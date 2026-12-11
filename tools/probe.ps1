# probe.ps1 — DBY2-W09 / DirtyFrag Legacy P0 cihaz provası (Windows, adb)
#
# Kullanım:
#   powershell -ExecutionPolicy Bypass -File tools\probe.ps1
#   powershell -ExecutionPolicy Bypass -File tools\probe.ps1 -Serial <cihaz-serial>
#
# Güvenlik: yalnızca OKUMA yapar. Rapor reports\probe-<zaman>.txt içine yazılır.

param([string]$Serial = "")

$ErrorActionPreference = "SilentlyContinue"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$OutDir = Join-Path $Root "reports"
if (!(Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$Out = Join-Path $OutDir ("probe-{0:yyyyMMdd-HHmmss}.txt" -f (Get-Date))

$AdbArgs = @()
if ($Serial -ne "") { $AdbArgs = @("-s", $Serial) }

function Say([string]$s) { Write-Host $s; Add-Content -Path $Out -Value $s }
function Sec([string]$s) { Say(""); Say("════════ $s ════════") }
function Sh([string]$cmd) {
    # Cihaz komutu çalıştır, çıktıyı hem ekrana hem rapora yaz
    Say("`$ adb shell $cmd")
    $raw = & adb @AdbArgs shell $cmd 2>&1
    foreach ($line in $raw) { Say(($line -replace "`r", "")) }
    Say("")
}
function Prop([string]$p) {
    $v = & adb @AdbArgs getprop $p 2>&1
    return ("$v" -replace "`r", "")
}

if (!(Get-Command adb -ErrorAction SilentlyContinue)) {
    Write-Host "HATA: adb bulunamadi. SDK Platform-tools'u indirin, klasoru PATH'e ekleyin ve PowerShell'i yeniden acin." -ForegroundColor Red
    exit 1
}

Say("══ DirtyFrag Legacy P0 — Cihaz Provası (Windows) ══")
Say("Tarih: " + (Get-Date -Format o))
Say("Host:  $env:COMPUTERNAME / $env:USERNAME")

$state = & adb @AdbArgs get-state 2>&1
if ("$state" -notmatch "device") {
    Write-Host "HATA: Cihaz bağlı değil. `n  - USB kablo, `n  - Ayarlar > Geliştirici seçenekleri > USB hata ayıklama açık, `n  - Ekrandaki RSA yetkilendirme penceresine İZİN VER." -ForegroundColor Red
    exit 1
}

# ───────────────── A. Kimlik ─────────────────
Sec "A. CİHAZ KİMLİĞİ"
$props = @(
  "ro.product.model","ro.product.name","ro.product.device",
  "ro.build.display.id","ro.build.version.incremental",
  "ro.build.version.release","ro.build.version.sdk",
  "ro.build.version.security_patch","ro.build.fingerprint",
  "ro.build.type","ro.build.tags","ro.debuggable",
  "ro.boot.flash.locked","ro.boot.verifiedbootstate","ro.boot.vbmeta.device_state",
  "ro.crypto.state","ro.bootmode"
)
foreach ($p in $props) { Say("$p = " + (Prop $p)) }
Sh "uname -a"
Sh "cat /proc/version"

# ───────────────── B. SELinux ─────────────────
Sec "B. SELINUX / GÜVENLİK DURUMU"
Sh "getenforce"
Sh "cat /sys/fs/selinux/enforce"

# ───────────────── C. Çekirdek Config ─────────────────
Sec "C. ÇEKİRDEK CONFIG (/proc/config.gz)"
Sh "ls -l /proc/config.gz"
$hasCfg = & adb @AdbArgs shell "test -f /proc/config.gz && echo YES || echo NO" 2>&1
if ("$hasCfg" -match "YES") {
    Say("--- anahtar config anahtarları ---")
    $cfg = & adb @AdbArgs shell "zcat /proc/config.gz 2>/dev/null || gunzip -c /proc/config.gz" 2>&1
    $keys = 'CONFIG_(INET_ESP|INET6_ESP|XFRM|XFRM_USER|USER_NS|CRYPTO_AUTHENC|CRYPTO_ECHAINIV|CRYPTO_AES|CRYPTO_CBC|CRYPTO_USER_API_AEAD|CRYPTO_USER_API_HASH|AF_RXRPC|RXRPC|KPROBES|KALLSYMS_ALL|MODULES|MODULE_SIG|MODULE_SIG_FORCE|MODULE_FORCE_LOAD|MODVERSIONS|IKCONFIG_PROC|CFI|CFI_CLANG|CFI_PERMISSIVE|SHADOW_CALL_STACK|FUTEX_PI|SECURITY_SELINUX_DEVELOP|RANDOMIZE_BASE|UNPRIVILEGED_BPF_DISABLED)='
    foreach ($line in $cfg) { if ("$line" -match "^$keys") { Say("$line" -replace "`r","") } }
} else {
    Say "UYARI: /proc/config.gz yok — vendor .ko'lardan vermagic okunacak (Bölüm E)."
}

# ───────────────── D. Semboller / kapılar ─────────────────
Sec "D. KALLSYMS / SÜREÇ KAPILARI"
Sh "cat /proc/sys/kernel/kptr_restrict"
Sh "cat /proc/sys/kernel/dmesg_restrict"
Sh "cat /proc/sys/kernel/modules_disabled"
Sh "cat /proc/sys/user/max_user_namespaces"
Say "--- /proc/kallsyms ilk 3 satır ---"
Sh "head -3 /proc/kallsyms"
Say "--- hedef semboller ---"
Sh "grep -E ' (kallsyms_lookup_name|selinux_state|call_usermodehelper_setup|invalidate_inode_pages2|aarch64_insn_patch_text|esp_input|esp6_input)$' /proc/kallsyms"
Sh "cat /sys/module/module/parameters/sig_enforce"

# ───────────────── E. Modül altyapısı ─────────────────
Sec "E. MODÜL ALTYAPISI (LKM stratejisi için)"
Sh "ls /vendor/lib/modules"
Say "--- ilk vendor .ko'dan vermagic (P2 hammaddesi) ---"
Sh "f=`$(ls /vendor/lib/modules/*.ko 2>/dev/null | head -1); echo dosya=`$f; [ -n `$f ] && grep -ao vermagic=[^[:cntrl:]]* `$f | head -1"
Sh "cat /proc/modules"

# ───────────────── F. XFRM / ESP / crypto ─────────────────
Sec "F. XFRM / ESP / CRYPTO MODÜLLERİ"
Sh "for m in esp4 esp6 xfrm_user authenc echainiv cbc aes algif_aead algif_hash af_alg rxrpc; do [ -d /sys/module/`$m ] && echo `$m=YUKLU || echo `$m=-; done"
Sh "ls /proc/net/xfrm_stat"

# ───────────────── G. Framework / zincir hedefleri ─────────────────
Sec "G. FRAMEWORK / ZİNCİR HEDEFLERİ"
Sh "service check ipsec"
Sh "ls -l /apex/com.android.runtime/bin/crash_dump64 2>/dev/null || echo crash_dump64_YOK"
Say "--- olası hook hedefleri (vendor .so, ilk 40) ---"
Sh "ls /vendor/lib64/*.so 2>/dev/null | head -40"
Sh "ls /system/lib64/libc++.so /apex/com.android.runtime/lib64/libc++.so 2>/dev/null"
Say "--- kurulu SU manager'ları ---"
Sh "pm list packages 2>/dev/null | grep -i -E 'ksu|kernelsu|apatch|magisk|df.root|dirtyfrag' || echo yok"

# ───────────────── H. Namespace / yetki ─────────────────
Sec "H. NAMESPACE / YETKİ TESTLERİ (shell)"
Sh "id"
Sh "cat /proc/self/status | grep -E 'CapEff|CapBnd|Seccomp'"

# ───────────────── I. Erişim ─────────────────
Sec "I. ERİŞİM / DEBUG KAPILARI"
Sh "dmesg 2>&1 | head -5"
Sh "logcat -d -t 20 2>&1 | head -25"

# ───────────────── J. Depolama ─────────────────
Sec "J. DEPOLAMA / YEDEK DURUMU"
Sh "df -h /data"
Say "⚠️  HATIRLATMA: Exploit denemesinden ÖNCE HiSuite yedeği alın. Brick riski var."

Say ""
Say "══ PROVA BİTTİ ══"
Say("Rapor: $Out")
Say "Sıradaki adım: tools\dfcanary\push_and_run.bat"
