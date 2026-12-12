# 03 — Porting Planı (P0 → P4)

Her fazın bir **çıkış kriteri** var; kriter sağlanmadan sonraki faza geçilmez.

## P0 — Cihaz provası (şu an)

**Araçlar:** `tools/probe.sh` (host), `tools/dfcanary` (native, adb ile cihaza
itilir ve shell'den çalıştırılır).

Toplananlar:

1. Kimlik: model, fingerprint, SPL (`ro.build.version.security_patch`),
   `uname -r`, `ro.boot.flash.locked`, `verifiedbootstate`.
2. Çekirdek config'i: `/proc/config.gz` → `CONFIG_INET_ESP`,
   `CONFIG_INET6_ESP`, `CONFIG_XFRM_USER`, `CONFIG_USER_NS`,
   `CONFIG_CRYPTO_AUTHENC/ECHAINIV/AES`, `CONFIG_CRYPTO_USER_API_AEAD`
   (algif_aead = CopyFail), `CONFIG_AF_RXRPC`, `CONFIG_KPROBES`,
   `CONFIG_MODULES`, `CONFIG_MODULE_SIG_FORCE`, `CONFIG_MODULE_FORCE_LOAD`,
   `CONFIG_MODVERSIONS`, `CONFIG_CFI*`, `CONFIG_KALLSYMS_ALL`,
   `CONFIG_FUTEX_PI` (GhostLock).
3. Kapılar: `kptr_restrict`, `dmesg_restrict`, `/proc/kallsyms`
   okunabilirliği, `modules_disabled`, `sig_enforce`.
4. Vendor modülleri: `/vendor/lib/modules/*.ko` listesi + ilk .ko'dan
   **gerçek vermagic string'i** (`grep -ao 'vermagic=[^ ]*...'`) — P2'nin ham
   malzemesi. (Yüklenmiş modüllerin vermagic'i sysfs'te görünmez; diskteki
   .ko'dan okunur.)
5. Framework: `service check ipsec`, `crash_dump64` yolu, hook hedefi
   kütüphaneleri, kurulu SU manager'ları.
6. dfcanary: `unshare(CLONE_NEWUSER|CLONE_NEWNET)`, `NETLINK_XFRM`,
   `AF_ALG(authenc…)` bind, `AF_RXRPC`, **XFRM_MSG_NEWSA (ESP, cbc(aes),
   cipher-only)** — bu tek başına `esp4` + `echainiv(authenc(digest_null,cbc(aes)))`
   zincirinin çekirdekte hazır olduğunu kanıtlar.

**Çıkış kriteri:** `reports/probe-*.txt` dosyası + dfcanary çıktısı.

## P1 — CBC yazma kanaryası (düşük riskli tam test)

> **Durum: TAMAM ✓ (2026-12-12, `alpha 0.1 #17`)** — cihazda
> `P1 CANARY PASS` / `PASS - cihaz YAZILABILIR (vulnerable)`.
> Ayrıntı: [docs/08](08-p1-yazma-primitifi-kazanildi.md).

Amaç: primitivi **kullanıcının kendi geçici dosyasına** kanıtlamak — hiçbir
sistem dosyasına yazılmaz.

Tasarım (docs/01 §3.4 spesifikasyonu):

1. `unshare(CLONE_NEWUSER|CLONE_NEWNET)` → kendi netns, `lo` up, tüm
   capability'ler map'te.
2. `NETLINK_XFRM` ile: IN policy (proto ESP, 127.0.0.1) + IN SA
   (SPI, transport, ealg `cbc(aes)` cipher-only).
3. UDP encap socket'i (`UDP_ENCAP=UDP_ENCAP_ESPINUDP`) 127.0.0.1:P'ye bağlanır.
4. Kanarya dosyası: 4096 B rastgele içerik, `O_RDONLY` + `MAP_SHARED` mmap;
   16 baytlık blok seçilir (`mevcut` okunur).
5. `IV = AES-ECB-DEC(key, mevcut) XOR istenen`; payload
   `[esph|IV|mevcut]` (40 B) hazırlanır; `vmsplice` 24 B + `splice(file →
   pipe)` 16 B + `splice(pipe → udp)`.
6. mmap'taki blok `istenen` ile değiştiyse → **PASS**: sayfa önbellek write
   primitive kanıtlanır. Değişmediyse: hangi aşamada düştüğü (splice dönüş
   sayısı, `xfrm_stat`, dmesg) loglanır → hükmü P0 verileriyle yorumla.

**Çıkış kriteri:** PASS/FAIL log'u. FAIL ise docs/02'deki yedek yollara
(CopyFail → GhostLock) geçilir; aynı kanarya iskeleti CopyFail için `AF_ALG`
bind ile tekrarlanır (CopyFail'de IV/splice yerine `authencesn` 4 baytlık
`seqno_lo` yazımı kullanılır — Theori PoC'su referans alınır, kendi kodumuz
yazılır).

## P2 — `dfroot.ko` 5.4.86-qgki portu

1. **Vermagic/CRC hammaddesi (P0'dan):** vendor .ko'lardan vermagic suffix'i,
   `module_layout` CRC'si, ortak sembol CRC'leri çıkarılır.
2. **İnşa:** herkese açık bir 5.4 ağacıyla (`torvalds v5.4` veya AOSP
   `android12-5.4`) `modules_prepare` + dış modül derlemesi; CFLAGS benzer
   DFRoot (`-Os -fno-addrsig …`).
3. **Yama (docs/01 §4):** `__versions` bölümü korunur ama girdiler vendor
   CRC'leriyle değiştirilir / silinir → "Broken toolchain" yolu geçer;
   vermagic suffix'i config'den eşleştirilir.
4. **Sembol stratejisi:** 5.4'te `kallsyms_lookup_name` export'lu → DFRoot'un
   kprobe kurulumu opsiyonel; `selinux_state`, `call_usermodehelper_*`,
   `invalidate_inode_pages2` gibi hedefler `/proc/kallsyms` + SHN_ABS yamasıyla
   da bağlanabilir (Jean7z dersi: her boot için yeniden üret).
5. **Doğrulama:** `insmod` denemesi **önce** yalnızca `init`'i `-ENODEV` ile
   dönen boş bir test modülüyle (yükleme kapısını izole test); sonra gerçek
   dfroot.ko.
6. **Huawei sertleştirme:** `CONFIG_CFI*`, PAC, olası vendor modülleri
   (`sec_*`) P0 çıktısına göre değerlendirilir; `insn_patch_text` yerine
   Huawei'de çalışacak SELinux permissive yolu P2 sonunda tek deneme ile.

**Çıkış kriteri:** test modülü `dmesg`'de "dfroot: …" satırı üretmeden
yüklenebiliyor (`/proc/modules`'da görünüyor) ve kaldırılabiliyor.

## P3 — APK zinciri (DFRoot fork)

1. `diabl0w/DFRoot` (GPL-2.0-only) **alt dizinde** fork edilir; lisans
   çakışması nedeniyle ana depo Apache-2.0 ile karışmaz, README'de belirtilir.
2. Uyarlanacaklar:
   - `ExploitRunner`: HOS'ta `IpSecManager` kullanılabilirliği doğrulanır (P0).
   - `detect_ko_target()`: Huawei hook hedefi kütüphanesi P0 dosya listesinden
     seçilir (Samsung `libbinderdebug.so` yerine HOS'ta farklı bir
     `vendor_file` etiketli .so).
   - `splicehelper` → `crash_dump64` köprüsü: HOS 4.2'de `crash_dump64` ve
     `crash_dump` alanı mevcutsa aynen; yoksa alternatif bridge (init alanı /
     `vendor_modprobe`) P0'a göre.
   - KO seçimi: hazır KMI seti yerine tek HOS KO'su (`dfroot-dby2.ko`).
3. **Tek tık UX:** tek buton = kur → çalıştır → log → ephemeral root durumu;
   başarısız koşuda autorun interlock (DFRoot'unki gibi), reboot = temiz
   sayfa.

**Çıkış kriteri:** cihazda `su -c id` → `uid=0` (oturum içi, reboot'a kadar).

## P4 — Dayanıklılık ve dağıtım

- `Autorun` (Expert modda): reboot sonrası otomatik reroot — untrusted_app
  BOOT_COMPLETED broadcast'i ile; başarısız koşu interlock'ı.
- DFReroot yaklaşımıyla **kalıcılık denemesi** (opsiyonel, riskli):
  system-UID app `packages.xml` enjeksiyonu — yalnızca P3 stabil olduktan sonra.
- Rapor şablonu: awesome-temporary-root'a `device-report` PR'ı (bulgularımız
  topluluğa geri kazanım).

## Risk protokolü (özet)

- Her fazda host log relay; cihaz tarafı log yok sayılır.
- Açıklanamayan reboot → dur, docs/00 §Güvenlik protokolü.
- Sistem dosyasına ilk yazma P3'te, tek hedef, öncesi tam yedek.
- Reboot'un root'u sileceği unutulmaz (ephemeral); "hayata döndürme" =
  her açılışta tek tıkla geri gelmek (P4 autorun) veya DFReroot kalıcılığı.
