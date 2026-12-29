# MatePad Air DBY2-W09 — DirtyFrag Legacy

**Hedef:** Kilitli bootloader'lı Huawei MatePad Air (DBY2-W09, Snapdragon 888,
HarmonyOS 4.2 / Android 12, kernel `5.4.86-qgki`) üzerinde **tek tıkla geçici
(ephemeral) root** — bootloader unlock olmadan.

Bootloader unlock bu cihazda mümkün değil (bkz. `docs/00-cihaz-ve-kilit-zinciri.md`),
bu yüzden kalıcı root (Magisk/APatch/KernelSU → boot.img flash) kapalı. Tek yol,
kilitli bootloader'da çalışan bir LPE zinciri: **DirtyFrag (CVE-2026-43284) Legacy
— 5.4 sendpage vektörü**.

> ⚠️ **Uyarı:** Bu depo güvenlik araştırmasıdır. Kernel exploit'leri cihazı
> bootloop'a sokabilir, veri kaybına veya brick'e yol açabilir. **Önce tam yedek
> al.** Yalnızca sahip olduğun veya açıkça test izni verilen cihazda dene.
> Her aşama host tarafında log ile yürütülmeyi ve açıklanamayan bir reboot'ta
> durulmayı gerektirir.

## Durum

| Faz | İçerik | Durum |
|-----|--------|-------|
| P0 | Cihaz provası (`tools/probe.sh`, `tools/dfcanary`) | 🔄 Araçlar hazır, cihaz raporu bekleniyor |
| P1 | CBC sayfa-önbellek yazma kanaryası (kendi dosyasına) | ⬜ Planlandı — `docs/01` içinde spesifikasyon |
| P2 | `dfroot.ko` 5.4.86-qgki LKM portu | ⬜ Planlandı — `docs/03` içinde strateji |
| P3 | APK zinciri (IpSecManager → splicehelper → hook → ksud) | ⬜ DFRoot tabanlı fork |
| P4 | Tek-tık arayüz + autorun + güvenlik kilitleri | ⬜ |

## Araştırma özeti (P0 öncesi)

- Vanilla v5.4 kaynak kodu incelendi: `udp_sendpage → ip_append_page →
  skb_append_pagefrags` **zero-copy** olarak pipe sayfalarını skb'ye bağlıyor
  (`get_page` + `skb_fill_page_desc`, kopya yok), ve `esp_input`
  `!skb_cloned()` fast path'inde **yerinde (in-place) decrypt** yapıyor.
  `SKBFL_SHARED_FRAG` bayrağı v5.4'te hiç yok. Yani DirtyFrag yazma primitivi
  5.4 çekirdeğinde **yapısal olarak mevcut** — "5.4'te ölü" hükmü yalnızca
  6.5+ `MSG_SPLICE_PAGES` yolunu baz alıyor, 5.4'ün eski sendpage yolunu
  kapsamıyor. Ayrıntı: `docs/01-dirtyfrag-legacy-5-4.md`.
- Aynı SoC (SM8350), aynı `5.4-qgki` dalında kilitli bir Galaxy S21 Ultra'da
  `uid=0` gözlemine dair yayımlanmış bir araştırma raporu var — en güçlü emare.
  `docs/02-feasibilite-kanitlari.md`.
- LKM yükleme kapısı çözüldü: v5.4 `kernel/module.c` "Broken toolchain"
  yolu (`__versions` içinde eşleşmeyen CRC'ler *geçirilir*) ve `same_magic()`
  CRC varken **kernel sürüm kısmını yok sayır** → vendor ağacı olmadan
  vermagic/CRC uyumu sağlanabilir. `docs/03-porting-plan.md`.

## Dizinler

```
docs/          Araştırma belgeleri (Türkçe)
tools/         Cihaz provası (host-side adb script + native kanary/önden-dinleme)
reports/       probe.sh çıktıları (git'e alınmaz — cihaza özel veri)
reference/     Harici klonlar: diabl0w/DFRoot, awesome-temporary-root,
               Jean7z 5.4 araştırma raporu, v5.4 çekirdek kaynak dosyaları (gitignore)
```

## Hızlı başlangıç

Windows (adb kurulu, tablet USB debugging açıkken — ayrıntı: `docs/04-windows-pc-adimlari.md`):

```bat
tools\probe.bat
tools\dfcanary\push_and_run.bat
```

Linux / macOS:

```bash
# 1) Tablet USB hata ayıklama ile bağlıyken:
tools/probe.sh

# 2) Native önden-dinleme (AF_ALG / XFRM / userns / esp4):
tools/dfcanary/build.sh && tools/dfcanary/push_and_run.sh
#    (veya hazır arm64 binary: adb push tools/dfcanary/dfcanary-arm64 /data/local/tmp/dfcanary)

# 3) Raporu incele: reports/probe-*.txt + reports/dfcanary-report.txt
```

## DirtyFrag uygulaması (fork, kullanıma hazır)

`dirtyfrag/` — **mitschud/DirtyFrag v1.19 vendor** (GPL-2.0, LICENSE korunur, yukarıdaki
kural gereği ayrı alt dizinde). Tek işlevsel fark: **Huawei MatePad Air DBY2-W09** için
`dfroot-huawei-5.4.ko` satırı (`{kmi=12, kernel 5.4}`) — P1 alpha kazanımlarıyla offline
derlendi (vermagic cihazla birebir, `__versions=0` → CRC kapısı yapısal bypass, 10.9 KB).

- Kurulum + koşu günlüğü rehberi: **docs/10-dirtyfrag-app.md**
- APK: `DirtyFrag-v<tag>-dby2.apk` (release; tag push'unda CI üretir)
- `.ko` derleme reçetesi (kanıtlanmış komutlar): docs/10 §2
- Ayakta kalan kapılar: `MODULE_SIG_FORCE` (sysfs yolu 5.4'te kilitli — doğrulandı),
  `CAP_SYS_MODULE` bounding set'i, HOS SELinux policy — koşu günlüğü hangi aşamada
  durduğunu basar.

> Eski `root-my-huawei-legacy` portu `arena/50156882-matepadair-sm8350` dalında durur;
> `main`/bu dal `dirtyfrag/` fork'una odaklıdır.

## Kaynaklar

- [diabl0w/DFRoot](https://github.com/diabl0w/DFRoot) — DirtyFrag Android loader (GPL-2.0-only)
- [mitschud/DirtyFrag](https://github.com/mitschud/DirtyFrag) — Samsung fork'u
- [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag) — özgün PoC (CVE-2026-43284/43500)
- [fynks/awesome-temporary-root](https://github.com/fynks/awesome-temporary-root) — yükleyici dizini
- [Jean7z/temporary-root-samsung-5.4-research](https://github.com/Jean7z/temporary-root-samsung-5.4-research) — 5.4-qgki kanıt raporu

Lisans: Apache-2.0 (mevcut LICENSE). DFRoot tabanlı kod eklenirse lisansı
**GPL-2.0-only** olacağı için ayrı bir alt dizinde ve açıkça belirtilerek tutulur.
