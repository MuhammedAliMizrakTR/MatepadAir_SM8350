# 02 — Feasibilite Kanıt Tablosu

Her satır kaynağına göre etiketlenmiştir:
**[Doğrulanmış kaynak]** = kamuya açık birincil kaynak;
**[Kullanıcı raporu]** = bağımsız doğrulanmamış topluluk gözlemi;
**[Hipotez]** = kanıtımız henüz yok.

| Kanıt | Ne söylüyor | Güven | DBY2-W09 için anlamı |
|-------|-------------|-------|----------------------|
| NVD CVE-2026-43284 CPE aralığı | **4.11 – 5.10.255** arası etkilenen; 5.4 resmen kapsam içinde | [Doğrulanmış] | Yasal zemin var; yama 5.4 LTS'te 2026'da çıktı, Huawei taşıdıysa P1 kanaryası reddeder |
| Vanilla v5.4 kaynak analizi (bu depo, `docs/01`) | sendpage yolu zero-copy + `esp_input` yerinde decrypt + `SKBFL_SHARED_FRAG` yok | [Doğrulanmış kaynak] | Primitiv 5.4'te **yapısal olarak mevcut** |
| [Jean7z S21 Ultra raporu](https://github.com/Jean7z/temporary-root-samsung-5.4-research) | Kilitli SM-G998U, kernel `5.4.274-qgki` (**SM8350, aynı qgki dalı**), hardened fork ile `uid=0` + KernelSU LKM oturumu gözlemlendi | [Kullanıcı raporu — en güçlü emare] | Aynı SoC + aynı dal; "5.4'te ölü" hükmüne karşı en somut delil. Rapor, success'ün splicehelper zinciriyle olduğunu ama mekanizmanın yayımlanmadığını söylüyor |
| [HirokiAkihiko dirtyfrag-research](https://github.com/HirokiAkihiko/dirtyfrag-research) | "5.4 ölü — `MSG_SPLICE_PAGES` (6.5+) gerekli; 5.4'te splice→UDP kopya" | [Doğrulanmış yazı] ama **analiz eksik** | Bu iddia yalnızca modern `sendmsg` yolunu baz alıyor; `udp_sendpage`→`ip_append_page` yolunu (`docs/01 §3.1`) dışarıda bırakıyor. 6.1 "accidental mitigation" bulgusuyla çelişki riski |
| [awesome-temporary-root](https://github.com/fynks/awesome-temporary-root) | 5.4 için "public upstream research infeasible"; tek 5.4-qgki raporu "User Reported / Experimental" | [Doğrulanmış yazı] | Resmî destek yok — port kendimizin işi |
| DFRoot KMI tablosu | `android12-5.10` ve üzeri; 5.4 diye bir KMI **yok** | [Doğrulanmış] | LKM'yi kendimiz üreteceğiz (P2), hazır KO yok |
| [DFRoot `--primitive` notu](https://github.com/diabl0w/DFRoot) | CopyFail (CVE-2026-31431), Dirty COW, Dirty Pipe seçenekleri; CopyFail **4.14–6.18.21** | [Doğrulanmış] | **5.4 kapsama içinde** → birinci yedek yol. Gereksinim: `algif_aead` + `authencesn(hmac(sha256),cbc(aes))` (P0'da `/sys/module/algif_aead` + AF_ALG bind testi) |
| [GhostLock CVE-2026-43499](https://www.cve.org/CVERecord?id=CVE-2026-43499) | Etki 2.6.39–7.1-rc1; **5.4 için yama sürümü listelenmiyor**; gereksinim yalnızca `CONFIG_FUTEX_PI` | [Doğrulanmış] | **İkinci yedek yol.** Resmi GhostLock app 5.4'ü "tasarım gereği" desteklemiyor (heap hardening); [k-o-n-t-o-r S21 FE `5.4.289-qgki`](https://github.com/k-o-n-t-o-r/ghostlock-sm-g990b) README-iddiası var (yine SM8350!) |
| Binder CVE-2023-20938 / BadSpin | GKI 5.4 ve 5.10 etkileniyordu; 2023 bültenlerinde yamalı | [Doğrulanmış] | HOS 4.2 SPL büyük olasılıkla 2023+ → **düşük olasılık**; P0'da SPL tarihi görülür |
| XDA 888 unlock bulgusu | ENG ABL ile 888 unlock **olmadığı** doğrulanmış | [Doğrulanmış yazı] | Unlock yolu kapalı → ephemeral root tek hedef |

## Cihaz-üstü doğrudan kanıt (2026-12-12): mitschud/DirtyFrag v1.19 logu

Kullanıcı, bağımsız çatal [mitschud/DirtyFrag v1.19](https://github.com/mitschud/DirtyFrag/releases/tag/v1.19)
APK'sını DBY2-W09 üzerinde çalıştırdı; ham log (cihazdan aynen):

```
SYSTEM
app version: 1.19
manufacturer: HUAWEI
model: DBY2-W09
android version: 12
security patch: 2022-08-01
kernel version: 5.4.86-qgki-g34d3f879d760-dirty
SETUP
found ko_target: /vendor/lib64/libbinderdebug.so
encap port: 48838
spi: 0x3412209e
PATCHING
patch: crash_dump64 <- splicehelper (1408 bytes)
patched 1408 bytes to /apex/com.android.runtime/bin/crash_dump64
uname -r is missing the Android version, trying system properties
ro.vendor.build.version.release = 11
ro.build.version.release        = 12
vendor and system releases disagree, using vendor 11 over system 12
Unsupported kernel 5.4 android 11 - no embedded module for it
EXPLOIT FAILED: FAILED TO PATCH FILES
```

### Analiz

1. **SA kuruldu ✓** — `encap port` + `spi` üretildi = `IpSecManager` yolu bu
   cihazda çalışıyor (docs/06 §1 öngörüsü doğrulandı; P1 saTest ile aynı akış).
2. **Yazma primitivi çalışıyor ✓** — `patch_helper()` `patch_file_cbc` sonrası
   `pread` ile geri-okuma doğrulaması yapıyor; log'da `DEVICE NOT VULNERABLE`
   yok ve bir sonraki aşama (`patch_ko`) çağrılmış → **primitiv bu cihazda
   doğrulandı = P1 verdict: VULNERABLE** (bağımsız araçtan).
3. **Başarısızlık modül seçiminde:** `uname -r` = `5.4.86-qgki-…` GKI
   `androidNN` token'ı taşımıyor (Huawei QGKI) → prop fallback → vendor=11 /
   system=12 çelişkisi → kmi=11. **Ancak kmi seçimi sonucu değiştirmez:**
   `select_ko_image()` önce kernel çiftine göre **kesin filtre** uygular;
   tabloda (`ko_select.h`) `5.4` satırı **hiç yok** (en eskisi `android12-5.10`;
   KMI'ler `Makefile`'da DDK konteynerlerinde üretiliyor) → her kmi'de aynı
   hata. [Issue #195](https://github.com/mitschud/DirtyFrag/issues/195) (5.4
   QGKI talebi) yorum bile eklenmeden kapatılmış; upstream `diabl0w/DFRoot`
   repo'da **hiçbir hazır `.ko` bulundurmuyor** (ağacında ko yok).
4. **Sonuç:** bu çatal bu cihazda **yapısal olarak bitemez** — LKM'yi kendimiz
   üreteceğiz (P2). `lkm/dfroot.c` yalnız200 satır ve `kprobes + UMH + namei`
   kullanıyor →5.4'e taşınabilir.

### P2 kapıları (kendi LKM'imiz için)

| Kapı | Durum |
|---|---|
| Kernel ağacı + tam `.config` | Vanilla v5.4.86 (codeload) + cihazın `proc_config_gz` configi (P0'da alındı) |
| vermagic `5.4.86-qgki-g34d3f879d760-dirty SMP preempt mod_unload aarch64 …` | `VERMAGIC_STRING` make değişkeni ile override edilebilir |
| `MODVERSIONS=y` semböl CRC'leri | Huawei `Module.symvers`'u yok → vanilla5.4.86+aynı config ile ** eşleşme şansı ** (kprobes/UMH çekirdek sembolleri değişmediyse tutar); tutmazsa `# MODULE_FORCE_LOAD` = duvar |
| `MODULE_SIG_FORCE=y` | `sig_enforce=0` root yazması gerekli (splice-root sonrası crash_dump domain'inden denenecek — Bölüm K) |
| Hızlı yedek | HOS 3.0 downgrade → farklı kernel/config → yeniden P0 |

## Sonuç (P0 öncesi)

1. **Birinci yol:** DirtyFrag ESP sendpage vektörü (docs/01) — kanıt:
   kaynak-kod analizi + aynı-dal S21 Ultra gözlemi. Risk: Huawei backport.
2. **Yedek 1:** CopyFail — 5.4 kapsamı kesin, prereq'leri ucuz test edilir.
3. **Yedek 2:** GhostLock 5.4 portu — CVE açık, ama exploit mühendisliği en
   zor olanı (heap hardening + CFI).

Hepsi tek bir provoke altyapısına bağlanır: `tools/probe.sh` + `tools/dfcanary`
sonuçları bu tabloyu cihaza özgü kesin cevaplara çevirir.
