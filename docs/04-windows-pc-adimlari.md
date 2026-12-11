# 04 — PC Adımları (USB Debugging, Windows)

Tableti USB ile PC'ye bağlayıp P0 provasını çalıştırmak için gereken her şey.

## Gerekenler

- Windows 10/11 PC, USB-C veri kablosu (şarj kablosu olmayan, veri taşıyan kablo)
- **adb** — Android SDK Platform-tools:
  <https://developer.android.com/tools/releases/platform-tools> (ZIP'i indir,
  klasörü aç, PATH'e ekle veya bu adımlarda klasör yolunu kullan)
- Tablette yedek **almış** olmak (HiSuite) — prova risksiz ama alışkanlık olsun

## Adım 0 — Tablette USB debugging'i aç

1. **Ayarlar → Tablet hakkında → Yapı numarası** satırına **7 kez** arka arkaya dokun
   → "Geliştirici oldunuz" uyarısı çıkar.
2. **Ayarlar → Sistem ve güncelleme → Geliştirici seçenekleri** (yerine göre
   "Ayarlar → Geliştirici seçenekleri"):
   - **USB hata ayıklama** → Açık
   - **Yedekleme ve geri yükleme** → geçici olarak kapalı kalabilir (prova için şart değil)
3. Kabloyu PC'ye tak. Tablette **"USB hata ayıklamasına izin verilsin mi?"**
   penceresi çıkar → **İzin ver** (bu pencere çıkmıyorsa kablo/priz değiş,
   farklı USB portu dene).

> ⚠️ HiSuite kurulu ve arka planda açıksa adb'yi engeller — **HiSuite'i tamamen
> kapat** (Görev Yöneticisi → HiSuite/hwtransport.exe sonlandır).

## Adım 1 — Bağlantıyı doğrula (cmd veya PowerShell)

```bat
adb devices
```

Beklenen çıktı:

```
List of devices attached
XXXXXXXXXXXX    device
```

- `unauthorized` → tabletteki izin penceresine **İzin ver** ver, tekrar dene
- `offline` → kablo/port değiştir
- liste boş → sürücü/HiSuite sorunu (yukarıdaki notlar)

## Adım 2 — Host provası (okumalı, ~1 dakika)

Depo kökünden:

```bat
tools\probe.bat
```

- Uçbirazım raporu ekrana yazar, ayrıca `reports\probe-<tarih>.txt` dosyasına kaydeder
- Ne yapar: kimlik/SPL, `/proc/config.gz` anahtarları, kallsyms kapıları,
  **vendor modüllerinden vermagic**, `service check ipsec`, `crash_dump64`,
  hook hedefi kütüphaneleri, userns denemesi — hepsi **okuma**

## Adım 3 — Native önden-dinleme (dfcanary, ~10 saniye)

```bat
tools\dfcanary\push_and_run.bat
```

- Hazır arm64 binary'yi (`dfcanary-arm64`, depoda derlenmiş halde) cihaza iter
  ve iki modu çalıştırır:
  - `info`: AF_ALG/CopyFail prereq, AF_RXRPC, unshare, config.gz, kallsyms
  - `xfrm`: izole namespace'de **ESP SA kurulumu** — `esp4` zincirinin çekirdekte
    hazır olduğunu kanıtlar ( DirtyFrag'un ön koşulu )
- Rapor: `reports\dfcanary-report.txt`

## Adım 4 — Raporları paylaş

`reports/` klasöründeki **iki dosyayı** (probe + dfcanary) buraya getir.
Sonuçlara göre P1 CBC yazma kanaryası yazılacak:

- `xfrm_NEWSA_esp_cbc(aes)` **PASS** → DirtyFrag yoluna devam
- `errno=93` → `CONFIG_INET_ESP`/`esp4` yok demektir; config raporuyla çapraz
  bakılır, yoksa CopyFail/GhostLock yedeklerine geçilir

## Sorun giderme

| Belirti | Çözüm |
|---------|-------|
| `adb` tanınmıyor | Platform-tools ZIP'ini aç, terminali **o klasörde** aç veya PATH'e ekle |
| `probe.bat` "powershell tanınmıyor" | Windows 10/11'de yerleşiktir; GPO kısıtıysa `powershell -ExecutionPolicy Bypass -File tools\probe.ps1` |
| `probe.ps1` açılmıyor / politika hatası | Yukarıdaki komutu elle çalıştır |
| Cihaz `unauthorized` kalıyor | Ayarlar → Geliştirici → **USB hata ayıklama izinlerini sıfırla**, tekrar bağlan |
| `push_and_run` "push başarısız" | Cihaz ekranı kilitliyse aç; `/data/local/tmp` yazma izni shell'de her zaman vardır |
| Çoklu cihaz | `adb devices` serial'ini al: `tools\probe.bat -Serial <serial>` ve `push_and_run.bat <serial>` |

## Linux / macOS alternatifi

```bash
tools/probe.sh
tools/dfcanary/build.sh && tools/dfcanary/push_and_run.sh   # build.sh NDK ister; hazır binary yok
# Hazır binary'yi de deneyebilirsin: adb push tools/dfcanary/dfcanary-arm64 /data/local/tmp/dfcanary
```
