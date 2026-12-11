# DirtyFrag Legacy — alpha 0.1

Huawei MatePad Air **DBY2-W09** (HarmonyOS 4.2, kernel `5.4.86-qgki-…-dirty`,
Android 12 / API 31) için tek tıkla (ephemeral) root zincirinin **ilk
test sürümü**. Bootloader unlock mümkün olmadığı için DirtyFrag
(CVE-2026-43284) page-cache write yaklaşımı hedeflenir; bu sürüm
 zincirin **P1 test altyapısını** teslim eder.

## Bu sürümde ne var

**İndirme:** [P1Test-alpha-0.1.apk](https://github.com/MuhammedAliMizrakTR/MatepadAir_SM8350/raw/main/tools/p1test/out/P1Test-alpha-0.1.apk)
(depo içi yol: `tools/p1test/out/P1Test-alpha-0.1.apk` — release asset
yüklemesi sandbox nedeniyle bu yayın için kapalıydı).

### 1. Test APK — `P1Test-alpha-0.1.apk`

* Tek Activity, hepsi senkron (~1–2 s): cihazda açmanız yeterli.
* `[1] selftest` — p1canary CBC/write-before-trim kanaryası.
* `[2] SA testi` — Android **IpSecManager** ile AES/CBC + UDP encap
  transport SA'sı kurulur (**izin, CAP_NET_ADMIN, userns, AF_ALG
  gerekmez**) ve `p1canary --write` cihazda çalışır.
* Ekran sonucu:
  * `PASS - cihaz YAZILABILIR (vulnerable)` → P1 yolu açık.
  * `FAIL - PATCHED veya SA kurulamadi` → kernel yamalı / SA kurulamadı.
  * `SA_HATA: …` → istisna metni.
* Rapor: `/sdcard/Android/data/com.matepadair.p1test/files/p1-test-report.txt`
  ve `adb logcat -d -s P1TEST`.

### 2. Kurulum (USB debugging)

```bat
adb install -r P1Test-alpha-0.1.apk
adb shell am start -n com.matepadair.p1test/.MainActivity
```

### 3. adb raporu (iki çıktıdan “adb çıkışı”)

Depodaki betik: `tools/p1test/collect_adb_report.sh` (Linux/macOS) /
`collect_adb_report.bat` (Windows) → `reports/p1test-device-report.txt`
(kernel, p1canary info/selftest/stress, paket durumu, uygulama raporu,
logcat).

### 4. Test durumu (çevrimdışı, bu yayın anında)

`tools/tests/run_tests.sh` → **11/11 PASS**:

* p1canary selftest + **stress 50 000 vektör** (781 hata enjeksiyonu)
* zig arm64 cross-build + ELF kontrolü, dfcanary build/probe
* DEX roundtrip (androguard), APK derin doğrulama
  (androguard + pyaxmlparser + **openssl PKCS7** + tamper testi)
* APK **bayt-bağımsız** tekrar üretilebilirlik

## İmzalama

* **Rastgele üretilmiş RSA-2048 anahtarı** (derlemede `keytool`;
  test anahtarı bilinçli olarak depoda, alpha için).
* v1/JAR imzası — saf Python PKCS7 (SHA-256). v2/v3 bloğu yok
  (targetSdk 28 + sideload için gerekmez).

## Sınırlar / sonraki adımlar

* Cihaz henüz elimde değil — SA akışı **cihazda henüz koşulmadı**;
  altyapının tamamı çevrimdışı test edildi.
* `p1canary --write` cihazda `PASS` bastığında P2'ye (5.4.86 LKM) geçilir.
* Cihaz yamalı çıkarsa **HOS 3.0 downgrade** mümkün; dönüşte kernel
  yeniden taranmalı (sonuçlar sürüme bağlıdır).
* HiSuite yedeği her denemeden **önce zorunlu**. Bu sürüm kalıcı root
  değildir — oturum sınırlıdır (ephemeral).

Depo: `MuhammedAliMizrakTR/MatepadAir_SM8350` · Belge: `docs/07-test-apk-ve-alpha-01.md`
