# 07 — Test APK ve alpha 0.1

> Durum: **alpha 0.1** — cihaz henüz elimde değil; her şey çevrimdışı
> geliştirildi ve test edildi. Bu belge APK'yı cihaza kurup çalıştırma,
> test paketini ve adb raporunu toplama adımlarını anlatır.

## 1. Ne teslim edildi

| Çıktı | Yol | Not |
|---|---|---|
| **Test APK** | `tools/p1test/out/P1Test-alpha-0.1.apk` | rastgele RSA-2048 anahtarıyla imzalı (v1/JAR), hedef SDK 28 |
| **adb raporu betiği** | `tools/p1test/collect_adb_report.sh` (Linux/macOS), `tools/p1test/collect_adb_report.bat` (Windows) | tek komutla cihaz raporunu `reports/` altına yazar |
| **Test paketi** | `tools/tests/run_tests.sh` | 11 test, hepsi çevrimdışı, `reports/host-test-report.txt` |
| p1canary (arm64) | `tools/p1canary/p1canary-arm64` | APK içinde `assets/p1canary` olarak (ABI'siz) — ilk açılışta `filesDir`'e kopyalanıp `+x` verilir |

### Test paketi (11/11 PASS)

```bash
tools/tests/run_tests.sh
# T01 ASCII (ps1/bat)          T02 shell sözdizimi
# T03 probe.ps1 statik         T04 p1canary gcc -Werror
# T05 selftest                 T06 stress 50k
# T07 zig arm64 cross-build    T08 dfcanary build+info
# T09 DEX smoke roundtrip      T10 APK build + derin doğrulama (24 kontrol)
# T11 APK bayt-bağımsız tekrar üretilebilirlik
```

APK doğrulaması (`verify_apk.py`) şunları kapsar: zip bütünlüğü, DEX
(imza/checksum/androguard parse, 8 method, try/catch yapıları), binary
manifest (paket/aktivite/MAIN/LAUNCHER + resource-map ID'leri), ELF64
aarch64, MANIFEST.MF/CERT.SF digest'leri, **openssl PKCS7 imza
doğrulaması** ve **bozulma (tamper) testi**.

## 2. Cihazda deneyim (tek adım)

```bat
:: Windows (USB debugging açıkken):
adb install -r tools\p1test\out\P1Test-alpha-0.1.apk
adb shell am start -n com.matepadair.p1test/.MainActivity
```

```bash
# Linux/macOS:
adb install -r tools/p1test/out/P1Test-alpha-0.1.apk
adb shell am start -n com.matepadair.p1test/.MainActivity
```

Uygulama açılınca testler **ekran üzerinde** (~1–2 saniye) koşar:

* `[1] selftest` — p1canary kanaryası (CBC trim / write-before-trim).
* `[2] SA testi` — Android **IpSecManager** ile SA kurulur (izin,
  CAP_NET_ADMIN, userns, AF_ALG gerekmez), AES/CBC + UDP encap transport
  SA'sı altında `p1canary --write` cihazda çalışır.
* **SONUC satırı**:
  * `PASS - cihaz YAZILABILIR (vulnerable)` → exploit yolu açık.
  * `FAIL - PATCHED veya SA kurulamadi` → kernel yamalı **veya** SA
    kurulamadı (saTest hata metnini de ekrana yazar).
  * `SA_HATA: ...` → istisna metni (ne olduğu yazılır).
* Rapor dosyası: `/sdcard/Android/data/com.matepadair.p1test/files/p1-test-report.txt`
* Logcat: `adb logcat -d -s P1TEST`

## 3. adb raporu toplama (iki çıktıdan "adb çıkışı")

```bash
tools/p1test/collect_adb_report.sh            # Linux/macOS
tools\p1test\collect_adb_report.bat           # Windows
```

Betik şunları `reports/p1test-device-report.txt` içine yazar:
cihaz kimliği, `uname`, p1canary push + `info` + `--selftest` +
`--stress 20000`, paket/dumpsys durumu, uygulama raporu pull'u,
`logcat P1TEST`, isteğe bağlı dfcanary.

> Güvenlik: betikler yalnızca `/data/local/tmp`'ye binary iteler ve
> okuma yapar; HiSuite yedeği **her denemeden önce zorunlu**.

## 4. İmzalama (rastgele anahtar)

* Anahtar: derleme sırasında `keytool` ile **rastgele üretilir**
  (`tools/p1test/pytool/p1test.jks`, şifre `p1test.pass` yanındaki
  dosyada — test anahtarı, alpha için bilinçli olarak repoda).
* İmza: saf Python PKCS7 (SHA-256, authenticated attributes yok →
  bayt-bağımsız), `openssl smime -verify` ile doğrulanır.
* v2/v3 bloğu yok (hedef SDK 28 + Android 12 sideload için gerekmez);
  cihaza kurulum v1 ile çalışır.

## 5. Sürüm notları (alpha 0.1)

* DirtyFrag Legacy P1 zinciri için **cihaz üstü test uygulaması**.
* Test APK'sı: `tools/p1test/out/P1Test-alpha-0.1.apk`.
* Beklenen cihaz: Huawei MatePad Air **DBY2-W09**, HarmonyOS 4.2
  (kernel `5.4.86-qgki-…-dirty`, Android 12 / API 31).
* Cihaz HOS 3.0'a dönerse (yamalı bulunursa) kernel **yeniden**
  taranmalı — P1 sonucu o sürüme bağlıdır.
* Bu bir **kalıcı root değildir**: oturum sınırlı (ephemeral) hedeftir.

## 6. Bilinen sınırlar

* Cihaz erişimi olmadığından SA akışı cihazda **henüz koşulmadı**;
  altyapının tamamı (DEX/AXML/imza/kanaryalar) çevrimdışı test edildi.
* `targetSdk=28` bilinçli: IpSecManager API'si ve imza kısıtları için
  en uyumlu seviye.
* DEX/AXML yazıcıları sıfırdan yazıldı (`pytool/dex.py`, `axml.py`) —
  asmali/disassembler bağımlılığı yoktur.
