# probe.ps1 - DBY2-W09 / DirtyFrag Legacy P0 cihaz provasi (Windows, adb)
#
# Kullanim:
#   powershell -ExecutionPolicy Bypass -File tools\probe.ps1
#   powershell -ExecutionPolicy Bypass -File tools\probe.ps1 -Serial <cihaz-serial>
#
# GUVENLIK: yalnizca OKUMA yapar. Rapor reports\probe-<zaman>.txt icine yazilir.
# Not: Dosya bilincli olarak saf ASCII - PowerShell 5.1 codepage sorunlari olmasin.
# Tasarim notlari (v2):
#   - adb ciktisi Start-Process + dosya redirect ile alinir: stderr yutulmaz,
#     pipe deadlock olmaz, her komut 30sn'de zaman asimina ugrar ve kill edilir.
#   - Cihaz komutlarina sonuna " < /dev/null" eklenir: stdin bekleyen komutlar
#     (orn. dosya verilmeyen grep) aninda EOF alir, takilma olmaz.

param([string]$Serial = "")

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$OutDir = Join-Path $Root "reports"
if (!(Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$Out = Join-Path $OutDir ("probe-{0:yyyyMMdd-HHmmss}.txt" -f (Get-Date))

$AdbArgs = @()
if ($Serial -ne "") { $AdbArgs = @("-s", $Serial) }

function Say([string]$s) { Write-Host $s; Add-Content -Path $Out -Value $s -Encoding UTF8 }
function Sec([string]$s) { Say(""); Say("======== $s ========") }

# adb'yi dosya-redirect + zaman asimi ile calistir. Dizgi: string[] parcalar.
# Bosluk iceren parcalar tirnak icine alinir ki adb tek argv alsin.
function Invoke-Adb([string[]]$Parts, [int]$TimeoutSec = 30) {
    $so = [System.IO.Path]::GetTempFileName()
    $se = [System.IO.Path]::GetTempFileName()
    $norm = @(foreach ($x in (@($AdbArgs) + @($Parts))) {
        if ($x -match "[ ]") { '"' + $x + '"' } else { $x }
    })
    $argline = $norm -join " "
    $p = $null
    try {
        $p = Start-Process -FilePath "adb" -ArgumentList $argline `
            -NoNewWindow -PassThru `
            -RedirectStandardOutput $so -RedirectStandardError $se
        $done = $p.WaitForExit($TimeoutSec * 1000)
        if (-not $done) {
            try { $p.Kill() } catch {}
            Add-Content -Path $so -Value "=== TIMEOUT: adb $TimeoutSec sn'de sonlandirildi ==="
        }
    } catch {
        Add-Content -Path $se -Value ("=== adb baslatma hatasi: " + $_.Exception.Message + " ===")
    }
    $o = ""; $e = ""
    try { $o = [System.IO.File]::ReadAllText($so) } catch {}
    try { $e = [System.IO.File]::ReadAllText($se) } catch {}
    Remove-Item $so, $se -Force -ErrorAction SilentlyContinue
    $combined = $o
    if ($e -and $e.Trim() -ne "") { $combined = $combined + "[stderr] " + $e }
    return $combined
}

# Cihaz komutu: parantezli alt kabuk + stdin EOF (pipeline'lar bozulmaz)
function Sh([string]$cmd) {
    Say("`$ adb shell $cmd")
    $text = Invoke-Adb -Parts @("shell", ("( " + $cmd + " ) < /dev/null"))
    $text = $text -replace "`r", ""
    $text = $text.TrimEnd("`n")
    if ($text -ne "") { foreach ($line in ($text -split "`n")) { Say($line) } }
    Say("")
}

function Prop([string]$p) {
    $v = Invoke-Adb -Parts @("shell", ("getprop " + $p + " < /dev/null"))
    $v = ($v -replace "`r", "").Trim()
    return $v
}

if (!(Get-Command adb -ErrorAction SilentlyContinue)) {
    Write-Host "HATA: adb bulunamadi. SDK Platform-tools'u indirin, klasoru PATH'e ekleyin ve PowerShell'i yeniden acin." -ForegroundColor Red
    exit 1
}

Say("======== DirtyFrag Legacy P0 - Cihaz Provasi (Windows, v2) ========")
Say("Tarih: " + (Get-Date -Format o))
Say("Host:  $env:COMPUTERNAME / $env:USERNAME")

$state = Invoke-Adb -Parts @("get-state")
$state = ($state -replace "`r", "").Trim()
if ($state -ne "device") {
    Write-Host "HATA: Cihaz bagli degil (adb get-state = '$state').`n  - USB kablo,`n  - Ayarlar > Gelistirici secenekleri > USB hata ayiklama acik,`n  - Ekrandaki RSA yetkilendirme penceresine IZIN VER." -ForegroundColor Red
    exit 1
}

# ---------------- A. Kimlik ----------------
Sec "A. CIHAZ KIMLIGI"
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

# ---------------- B. SELinux ----------------
Sec "B. SELINUX / GUVENLIK DURUMU"
Sh "getenforce"
Sh "cat /sys/fs/selinux/enforce"

# ---------------- C. Cekirdek Config ----------------
Sec "C. CEKIRDEK CONFIG (/proc/config.gz)"
Sh "ls -l /proc/config.gz"
$hasCfg = Invoke-Adb -Parts @("shell", "test -f /proc/config.gz && echo YES || echo NO")
if ("$hasCfg" -match "YES") {
    Say("--- anahtar config anahtarlari (y=degildir; '=m' veya eksik goreceksin) ---")
    $cfg = Invoke-Adb -Parts @("shell", "(zcat /proc/config.gz 2>/dev/null || gunzip -c /proc/config.gz) < /dev/null")
    $keys = 'CONFIG_(INET_ESP|INET6_ESP|XFRM|XFRM_USER|USER_NS|CRYPTO_AUTHENC|CRYPTO_ECHAINIV|CRYPTO_AES|CRYPTO_CBC|CRYPTO_USER_API_AEAD|CRYPTO_USER_API_HASH|CRYPTO_GCM|AF_RXRPC|RXRPC|KPROBES|KALLSYMS|KALLSYMS_ALL|MODULES|MODULE_SIG|MODULE_SIG_FORCE|MODULE_FORCE_LOAD|MODULE_UNLOAD|MODVERSIONS|IKCONFIG|IKCONFIG_PROC|CFI|CFI_CLANG|CFI_PERMISSIVE|SHADOW_CALL_STACK|FUTEX|FUTEX_PI|SECURITY_SELINUX|SECURITY_SELINUX_DEVELOP|RANDOMIZE_BASE|UNPRIVILEGED_BPF_DISABLED)='
    $found = 0
    foreach ($line in ($cfg -split "`n")) {
        $l = ($line -replace "`r", "")
        if ($l -match "^$keys") { Say($l); $found++ }
        if ($l -match "^# CONFIG_.* is not set" -and $l -match "USER_API_AEAD|USER_API_HASH|AF_RXRPC|RXRPC|MODULE_FORCE_LOAD|MODULE_SIG_FORCE|CFI_PERMISSIVE") { Say($l); $found++ }
    }
    if ($found -eq 0) { Say("(config okunamadi veya anahtarlar bulunamadi)" ) }
} else {
    Say "UYARI: /proc/config.gz yok - vendor .ko'lardan vermagic okunacak (Bolum E)."
}

# ---------------- D. Semboller / kapilar ----------------
Sec "D. KALLSYMS / SUREC KAPILARI"
Sh "cat /proc/sys/kernel/kptr_restrict"
Sh "cat /proc/sys/kernel/dmesg_restrict"
Sh "cat /proc/sys/kernel/modules_disabled"
Sh "cat /proc/sys/user/max_user_namespaces"
Say "--- /proc/kallsyms ilk 3 satir ---"
Sh "head -3 /proc/kallsyms"
Say "--- hedef semboller ---"
Sh "grep -E ' (kallsyms_lookup_name|selinux_state|call_usermodehelper_setup|invalidate_inode_pages2|aarch64_insn_patch_text|esp_input|esp6_input)$' /proc/kallsyms"
Sh "cat /sys/module/module/parameters/sig_enforce"

# ---------------- E. Modul altyapisi ----------------
Sec "E. MODUL ALTYAPISI (LKM stratejisi icin)"
Sh "ls /vendor/lib/modules"
Say "--- vermagic (shell okuyamiyorsa bos kalir; vermagic uname+config'ten uretilir) ---"
Sh "grep -a -m1 -o vermagic=.* /vendor/lib/modules/*.ko 2>/dev/null"
Sh "cat /proc/modules"

# ---------------- F. XFRM / ESP / crypto ----------------
# Not: =y olanlar builtin'dir, /sys/module/<ad> her zaman olmayabilir;
# kesin kanit config (Bolum C) + dfcanary xfrm NEWSA testidir.
Sec "F. XFRM / ESP / CRYPTO MODULLERI"
Sh 'for m in esp4 esp6 xfrm_user authenc echainiv cbc aes algif_aead algif_hash af_alg rxrpc; do if [ -d /sys/module/$m ]; then echo $m=YUKLU; else echo $m=-; fi; done'
Sh "ls /proc/net/xfrm_stat"

# ---------------- G. Framework / zincir hedefleri ----------------
Sec "G. FRAMEWORK / ZINCIR HEDEFLERI"
Sh "service check ipsec"
Sh "ls -l /apex/com.android.runtime/bin/crash_dump64"
Say "--- olasi hook hedefleri (vendor .so, okunabilir ilk 40) ---"
Sh "ls /vendor/lib64/*.so 2>/dev/null"
Sh "ls /system/lib64/libc++.so /apex/com.android.runtime/lib64/libc++.so"
Say "--- kurulu SU manager'lari ---"
Sh "pm list packages | grep -i -E 'ksu|kernelsu|apatch|magisk|df.root|dirtyfrag'"

# ---------------- H. Namespace / yetki ----------------
Sec "H. NAMESPACE / YETKI TESTLERI (shell)"
Sh "id"
Sh "cat /proc/self/status | grep -E 'CapEff|CapBnd|Seccomp'"

# ---------------- I. Erisim ----------------
Sec "I. ERISIM / DEBUG KAPILARI"
Sh "dmesg | head -8"
Sh "logcat -d -t 20"

# ---------------- J. Depolama ----------------
Sec "J. DEPOLAMA / YEDEK DURUMU"
Sh "df -h /data"
Say "!! HATIRLATMA: Exploit denemesinden ONCE HiSuite yedegi alin. Brick riski var."

# ---------------- K. CAP SINIRLARI / HUAWEI DEBUG SURUCULERI ----------------
Sec "K. CAP SINIRLARI / HUAWEI DEBUG SURUCULERI (P2 kapilari)"
Say "--- init (pid1) capability'leri: CAP_SYS_MODULE (bit16) burada olmali ---"
Sh "grep -E 'Cap(Prm|Eff|Bnd)' /proc/1/status"
Say "--- sig_enforce dosya izinleri (yazilabilirlik P2'nin anahtari) ---"
Sh "ls -l /sys/module/module/parameters/sig_enforce"
Say "--- Huawei r* debug suruculeri: proc girisleri ---"
Sh "ls -d /proc/r*"
Say "--- Huawei r* debug suruculeri: dev node'lari ve izinleri ---"
Sh "ls -l /dev/r*"
Say "--- ek: /dev altindaki ozel node'lar (df, kmsg disi) ---"
Sh "ls -l /dev/df /dev/dfr0 /dev/dfm0 /dev/dfINIT /dev/dfTP_OK"

Say ""
Say("======== PROVA BITTI ========")
Say("Rapor: $Out")
Say "Siradaki adim: tools\dfcanary\push_and_run.bat"
