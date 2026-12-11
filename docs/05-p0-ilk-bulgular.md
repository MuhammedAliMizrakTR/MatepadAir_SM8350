# 05 — P0 İlk Bulgular (ilk tam probe koşusu, 2026-12-11)

Cihaz: DBY2-W09, **HOS 4.2.0.236 (C432 = Avrupa/global)**, Android 12 / API 31,
kernel `5.4.86-qgki-g34d3f879d760-dirty` (**derleme: 2026-05-20**), SELinux
`Enforcing`, bootloader **kilitli** (`flash.locked=1`, `verifiedbootstate=green`),
`ro.debuggable=0`.

> SPL özelliği `2022-08-01` görünüyor — Huawei bu alanı güncellemiyor; asıl
> soru çekirdeğin yaması (aşağıda P1).

## 1. Verdict tablosu (config + canlı)

| Kapı | Sonuç | Sonuç/etki |
|------|-------|------------|
| `INET_ESP=y`, `INET6_ESP=y`, `XFRM_USER=y`, `CRYPTO_AUTHENC/ECHAINIV/CBC/AES=y` | ✅ | **DirtyFrag ESP zinciri çekirdekte tam hazır** — tek eksik: canlı SA testi (dfcanary `xfrm`) |
| `# CONFIG_CRYPTO_USER_API_AEAD is not set` | ❌ | **CopyFail (CVE-2026-31431) ÖLÜ** — algif_aead yok |
| `# CONFIG_AF_RXRPC is not set` | ❌ | **RxRPC varyantı ÖLÜ** |
| `CONFIG_USER_NS=y` | ✅/❓ | userns var; yetkisiz açılıp açılmadığı dfcanary `info` testinde |
| `CONFIG_KPROBES=y`, `KALLSYMS_ALL=y` | ✅ | LKM sembol çözümü kprobe ile çalışır (5.4'te `kallsyms_lookup_name` export'lu — ikisi de yol) |
| `CONFIG_FUTEX_PI=y` | ✅ | **GhostLock (CVE-2026-43499) yedek yolunun prereq'i var** |
| `MODULE_SIG_FORCE=y`, `# MODULE_FORCE_LOAD is not set` | ⚠️ | **İmzasız .ko reddedilir; force yok. P2'nin ana kapısı: `sig_enforce` paramının root ile yazılabilirliği** (init domain'inden denenecek). Yazılamazsa modül yolu kapanır → strateji değişir |
| `CFI_CLANG=y` (+`CFI_PERMISSIVE` yok), `SHADOW_CALL_STACK=y` | ⚠️ | Kernel **text patching yasak**; LKM yalnızca data yazımı (`selinux_state`) + UMH kullanacak |
| `MODVERSIONS=y` | ℹ️ | vendor `.ko`'lar shell'den **okunamıyor** (DAC) → CRC çıkarma iptal; strateji: **vermagic'i uname+config'ten yeniden kur** + `__versions` bölümünü **boyut 0** bırak ("Broken toolchain" yolu — `module.c:1306` kanıtlı, `same_magic` CRC varken sürüm kısmını atlar) |
| shell: `kallsyms/kptr/dmesg/sysctl/sig_enforce` → **Permission denied** | ℹ️ | Huawei shell'i sertleştirmiş; semboller shell'den görünmez. LKM tarafı kprobe ile kendi çözer (sorun değil) |
| shell `CapEff=0`, **`CapBnd=0xc0`** (yalnız SETUID/SETGID) | ❓ | **Kritik soru: init'in (pid1) CapBnd'sinde `CAP_SYS_MODULE` (bit16) var mı?** Yoksa hiçbir süreç runtime'da modül yükleyemez → probe **Bölüm K** eklendi |
| `service check ipsec` → **found** | ✅ | `IpSecManager` API'si hazır (SA kurulumu için CAP_NET_ADMIN gerekmez) |
| `crash_dump64` mevcut (755, okunur) | ✅ | DFRoot `splicehelper` köprüsü mümkün |
| `/apex/.../libc++.so` + `/system/lib64/libc++.so` | ✅ | Hook hedefi adayı |
| **`com.rifsxd.ksunext` kurulu** | ✅✅ | **KernelSU-Next zaten kurulu** → P3'te `libksud.so` bu yöneticiden gelir, manager entegrasyonu yarı hazır |
| Kernel derleme tarihi **2026-05-20** | ⚠️ | CVE-2026-43284 ana yaması (2026-05-05/08) **sonrasında** derlenmiş. 5.4 LTS upstream'de yama yok; Huawei elle taşıdıysa P1 kanaryası anında reddeder. **P1 = kesin hüküm** |

## 2. Yeni araştırma kolları (bu koşu çıktıları)

1. **Huawei `r*` debug sürücüleri:** `rBattery rEmmc rF2fs rIO rMemleak
   rProcess rScsi rSd rmem rfile rdbg rmissile ...` — üretim build'inde yüklü
   (`rdbg` `/proc/modules`'da). Bunlar Huawei iç test sürücüleri; zayıf
   kontrol sunan bir `proc`/`dev` arayüzü **modül yüklemekten kısa yol**
   olabilir. Probe **Bölüm K** bunların `/proc/r*` ve `/dev/r*` girişlerini
   toplayacak (izinlerle).
2. **`sig_enforce` yazılabilirliği:** `ls -l` (Bölüm K) dosya modunu
   gösterecek; `0644` ise root (init domain shellcode) `0` yazıp imzasız
   `insmod` açabilir.
3. **init CapBnd:** `/proc/1/status` (Bölüm K). `CAP_SYS_MODULE` yoksa
   modül yolu baştan imkânsız, alternatif: LKMsız kalıcılaştırıcı (yalnız
   sayfa-önbellek primitiviyle uid0 daemon — KernelSU'suz su yönetimi
   kısıtlı olur).

## 3. Sıradaki adım

1. `tools\dfcanary\push_and_run.bat` → **`xfrm_NEWSA_esp_cbc(aes)` canlı
   testi** (P0'un tek eksik kesin cevabı) + unshare/AF_ALG durumu.
2. Güncellenmiş `tools\probe.bat` (Bölüm K) → sig_enforce modu, init caps,
   r* sürücü düğümleri, `MODULE_UNLOAD`.
3. Çıktılar → **P1 CBC yazma kanaryası** (kullanıcının kendi dosyasına,
   netns izole) yazılır.
