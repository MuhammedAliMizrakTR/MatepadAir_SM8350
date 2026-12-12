# 08 — P1 TAMAM: Cihaz yazılabilir (canlı kanıt)

> **Durum: P1 PASS — 2026-12-12, `alpha 0.1 #17`**
> `SONUC: PASS - cihaz YAZILABILIR (vulnerable)`

## 1. Cihaz kanıtı (DBY2-W09, ekran görüntüsü 21:12)

```
=== P1 TEST RAPORU (alpha 0.1 #17) ===
DBY2-W09 | API 31 | 5.4.86-qgki-g34d3f879d760-dirty[1]
== p1canary selftest (v5.4 esp_input simulator) ==
SELFTEST PASS (all checks)
current: 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
desired: deadbeef101112131415161718191a1b
sent: 40-byte ESP-in-UDP payload (spi=0x8426aa4 seq=1)
after:  deadbeef101112131415161718191a1b
P1 CANARY PASS: file page modified as desired
SONUC: PASS - cihaz YAZILABILIR (vulnerable)
```

Ne oldu (adım adım):

1. `IpSecManager.openUdpEncapsulationSocket()` → **encap socket açıldı**
   (manifest'e eklenen `android.permission.INTERNET` şartı — bkz. §4).
2. `allocateSecurityParameterIndex(127.0.0.1)` → **SPI `0x8426aa4`** atandı
   (nested sınıf düzeltmesi PR #13 ile — `IpSecManager$SecurityParameterIndex`).
3. `IpSecTransform` (AES/CBC + UDP encap transport mode) **kuruldu**.
4. Kanarya 40 B ESP-in-UDP paketi gönderdi (`seq=1`, ilk paket replay
   penceresine girer).
5. Kernel `esp_input`: decrypt → **IV ile CBC zinciri** → `esp_remove_trailers`
   hatası olsa bile **yazma trim'den ÖNCE** gerçekleşti:
   dosya sayfasındaki `5A…5A` (64 B), `deadbeef1011…1a1b` (16 B) ile
   **değiştirildi** → `P1 CANARY PASS`.

## 2. Ne ispatlandı

| İddia | Durum |
|---|---|
| CVE-2026-43284 (`write-before-trim`) bu cihaz kernel'inde **canlı** | **[Doğrulanmış — 2026-12-12]** |
| Huawei backport yapmamış (kernel 2026-05-05 sonrası kuruldu, f4c50a4034e6 penceresi) | **[Doğrulanmış]** |
| `esp_remove_trailers` trim hatası yazmayı engellemez (hostile trailer selftest + cihaz) | **[Doğrulanmış]** |
| 16 B keyfi yazma (CBC IV manipülasyonu → desired) | **[Doğrulanmış]** |
| IpSecManager SA yolu HOS 4.2'de çalışıyor (izinler + nested SPI + API 31) | **[Doğrulanmış]** |
| Anti-replay: `seq=1` ilk paket, yanlış-SPI/replay droplu (selftest) | **[Doğrulanmış]** |

**P1 çıkış kriteri (docs/03) karşılandı:** cihazda `P1 CANARY PASS` +
`PASS - cihaz YAZILABILIR (vulnerable)`.

## 3. P2 kapıları — güncel durum (docs/02 tablosunun devamı)

| Kapı | Durum |
|---|---|
| Write primitive (P1) | **TAMAM ✓ (bu belge)** |
| Kernel ağacı + `.config` | Vanilla v5.4.86 (codeload) + cihaz `proc_config_gz` (P0'da alındı) |
| vermagic `5.4.86-qgki-g34d3f879d760-dirty …` | `VERMAGIC_STRING` make değişkeni ile override — **sırada** |
| `MODVERSIONS=y` semböl CRC'leri | Huawei `Module.symvers` yok → vanilla 5.4.86 + aynı config CRC eşleşme şansı; tutmazsa `# MODULE_FORCE_LOAD` duvar |
| `MODULE_SIG_FORCE=y` | `sig_enforce=0` root yazması gerekir (splice-root sonrası crash_dump domain'inden — Bölüm K) |
| Hızlı yedek | HOS 3.0 downgrade → farklı kernel/config → yeniden P0 |

## 4. Cihaz-koşu dersleri (bu sürümde kırılan üç baraj)

| Sürüm | Hata | Kök neden | Çözüm |
|---|---|---|---|
| #10–#15 | `NoSuchMethodError: …SecurityParameterIndex` | AOSP'de sınıf **nested** (`IpSecManager$SecurityParameterIndex`) | PR #13 |
| #15 | `SocketException: socket failed: EPERM` | Manifest'te `uses-permission` **yok** → `socket()` izinsiz (paranoid network / AID_INET) | PR #16: `android.permission.INTERNET` |
| #16 | `ArrayIndexOutOfBoundsException: length=16; index=16` | `desired` 20 byte, dizi 16 byte (AIOOBE, SA zinciri **o ana kadar çalışmıştı**) | PR #17: desired 16 B + `assert` |

> Not: `#15`–`#16` arası her hatada SA zincirinin bir parçası daha
> doğrulandı: socket → SPI → transform → paket → yazma. Art arda üç
> "ilerleme kaydı" = P1'in tamamlanma grafiği.

## 5. Sürüm

- APK: `tools/p1test/out/P1Test-alpha-0.1.apk` (48729 B,
  sha256 `b7a016c5572fba031ad1669cae8c4669efc1a506a1bb42815471b0ff16eeffab`)
- Ham bağlantı: `https://github.com/MuhammedAliMizrakTR/MatepadAir_SM8350/raw/main/tools/p1test/out/P1Test-alpha-0.1.apk`
- Testler: `tools/tests/run_tests.sh` → 11/11 PASS (host)
