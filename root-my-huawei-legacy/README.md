<div align="center">

<img src="../root-my-huawei-legacy/icon-preview.png" width="104" alt="Root-My-Huawei-Legacy ikonu" />

# Root-My-Huawei-Legacy

**Huawei MatePad Air (DBY2-W09) için tek tıkla ephemeral root —
bootloader kilitli cihaz, unlock mümkün değil.**

![minSdk 28 · targetSdk 37](https://img.shields.io/badge/minSdk-28%E2%80%93targetSdk%2037-blue)
![Apache 2.0 license](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

</div>

> [!WARNING]
> Root denemesi cihazı dondurabilir veya yeniden başlatabilir. Denemeden önce
> **HiSuite ile tam yedekleme yapın**. Deneme öncesi tam reboot, başarısız
> denemeden sonra da tam reboot yapın. Root **yeniden başlatmada sıfırlanır**
> (ephemeral) — kalıcı değildir.

**Yapımcı: Mualiy (MuhammedAliTR)**
· Repo: `MuhammedAliMizrakTR/MatepadAir_SM8350` → `root-my-huawei-legacy/`

Kaynak uygulama: [Root My Galaxy Ultra](https://github.com/xorpix/Root-My-Galaxy-Ultra)
(Apache-2.0), kendisi de [Root My Galaxy Next](https://github.com/rushiranpise/RootMyGalaxyNext)
tabanlıdır. Bu port; ad, paket (`com.neo.root.huawei.legacy`), SDK aralığı,
ikon ve Huawei yükleriyle DBY2-W09'a uyarlandı. Tam uyum listesi:
[`HUAWEI-PORT.md`](HUAWEI-PORT.md).

## Öne çıkanlar

| Özellik | Açıklama |
|---|---|
| **Tek tıkla ephemeral root** | Ana ekranda tek düğme; reboot'ta sıfırlanır, tekrarlanır. |
| **İlk kilit açmadan önce root** | Açılış yardımcısı (Boot helper) ile PIN ekranından önce geri gelir — en önemli özellik. |
| **Açılışta root** | İsteğe bağlı otomatik yeniden kurulum + otomatik yazılımsal yeniden başlatma. |
| **Shizuku yöntemi** | Kablosuz ADB üzerinden Shizuku. |
| **Kablosuz ADB** | Ayarlardan etkinleştirme/yönetme. |
| **Çalışma yönetimi** | Zygote'u yeniden başlat · Yazılımsal yeniden başlatma · Root olmadan yeniden başlat · **Pil kullanımı** · **Artık dosyalar**. |
| **5 KernelSU çeşidi** | KernelSU · KernelSU-Next · BakaSU · KowSU · SukiSU Nova — her biri kendi `df-DBY2W09-<flavor>.ko` yüküyle. |
| **Çevrimdışı yükler** | Huawei KO + dfroot payload'ları APK'nın içinde (offline). |
| **SusFS 2.3.0** | SusFS entegrasyonu (hedef sürüm 2.3.0). |

## Cihaz ve kernel desteği

| Cihaz | Kernel | Yöntem |
|---|---|---|
| MatePad Air **DBY2-W09** (C432), SM8350, API 31 | `5.4.86-qgki-g34d3f879d760-dirty`, `aarch64`, 4 KB sayfa | DirtyFrag (P1 kanıtlandı: cihaz YAZILABİLİR) |
| — | `5.4.86-qgki` ailesi, `arm64-v8a` | GhostLock (yedek yol) |

> Kernel ailesi uyuşması root'u tek başına garanti etmez; her firmware
> güncellemesinden sonra yeniden deneyin.

## Başlarken

1. Releases'tan APK'yı kurun ve uygulamayı açın.
2. Ana ekranda model/ kernel bilgisini doğrulayın (DBY2-W09 / 5.4.86-qgki).
3. **Ayarlar → Çalışma yönetimi → KernelSU flavour** altından backend seçin.
4. Shizuku kullanacaksanız **kablosuz ADB** üzerinden Shizuku'yu başlatıp
   izni verin; Shizuku root ile değil **shell** olarak çalışmalıdır.
5. Ana ekranda root'u başlatın; yönetici uygulamada backend'in çalıştığını
   doğrulayın ve bu uygulamaya süper kullanıcı izni verin.

**İlk kilit açmadan önce root** için: önce "Açılışta root" + "İlk kilit
açmadan önce root" kurulumunu tamamlayın; açılış yardımcısı
(**Boot helper**) bölümünden yardımcıyı kurun/güncelleştirin.

## Backend ve yönetici uygulamalar

| Backend | Yönetici kaynakları |
|---|---|
| KernelSU | [Manager (ZIP)](https://nightly.link/tiann/KernelSU/actions/runs/48970396712/manager.zip) |
| KernelSU-Next | [Manager (ZIP)](https://nightly.link/KernelSU-Next/KernelSU-Next/actions/runs/48713808557/manager.zip) |
| BakaSU | [Manager (ZIP)](https://nightly.link/Baka-SU/BakaSU/actions/runs/48902144481/Manager-release.zip) |
| KowSU | [Official builds](https://github.com/KOWX712/KernelSU/actions/workflows/build-manager.yml) |
| SukiSU Nova | [Manager APK](https://codeberg.org/zako_nya/SukiSU/releases/download/manager-ci/SukiSU_Nova_v3.0.0-r1_35189-arm64-v8a-release.apk) |

- **Bir boot'ta tek backend** kullanın; değiştirmeden önce tam reboot yapın.
- Yönetici sürümü ≠ yüklenen sürücü sürümü; UAPI numarasını kontrol edin.
- Yükler APK'nın içindedir — rooting indirme gerektirmez ("Çevrimdışı").

## SusFS

Root aktif olduktan sonra yöneticide bu uygulamaya süper kullanıcı izni verin,
ardından uygulamada SusFS'i etkinleştirin. Hedef sürüm **SusFS 2.3.0**;
doğrulama canlı SusFS API'si üzerinden yapılır, kısmi/aktif modül tekrar
yüklenmez.

## Ayarlar (özet)

| Ayar | Amaç |
|---|---|
| KSU modüllerini devre dışı bırak | Modül sorunlarında modüllersiz başlat. |
| Tüm root durumunu sıfırla | Yıkıcı kurtarma seçeneği — normalde kapalı. |
| Görüntü partition'larını koru | Varsayılan açık; image flashing'i engelleyebilir. |
| Kurtarma yönetimi | Root'lu oturum için modül/framework yeniden başlatma. |
| **Açılış yardımcısı** (eski: Odin erişimi) | Açılış yardımcısını kurar/günceller; "İlk kilit açmadan önce root" için zorunlu. |
| Açılışta root | Otomatik kök geri kurulumu. |
| **İlk kilit açmadan önce root** | PIN ekranında root'u geri getirir (açılış yardımcısı ile). |
| Zygote'u yeniden başlat / Yazılımsal yeniden başlatma / Root olmadan yeniden başlat | Çalışma yönetimi eylemleri. |
| **Pil kullanımı** · **Artık dosyalar** | İzleme ve temizlik. |

## Sorun giderme

| Belirti | Ne yapılacak |
|---|---|
| Desteklenmiyor | Model/kernel/ABI/sayfa boyutunu doğrulayın (DBY2-W09, 5.4.86, arm64, 4K). |
| Deneme başarısız/donma | **Tam reboot** + tekrar deneyin; aynı boot'ta tekrar tekrar denemek çözüm değildir. |
| Root var ama modül çalışmıyor | Yönetici loglarını ve modül gereksinimlerini kontrol edin. |
| Shizuku "Invalid auth token" | Kayıtlı start token'ını silin/yenileyin. |
| Reboot'ta root kayboldu | Bu normaldir (ephemeral) — "Açılışta root" etkinleştirin veya uygulamayı tekrar çalıştırın. |

Hata raporu için: **Geçmiş**'ten ilgili koşuyu dışa aktarıp app sürüm/build,
firmware, seçili backend ve son başarılı adımı ekleyin.

## Kaynaktan derleme

Depo kökünde (`root-my-huawei-legacy/` altında — `gradlew.bat` +
`settings.gradle.kts` ile aynı dizin):

```powershell
# Windows
cd root-my-huawei-legacy
.\\gradlew.bat :app:assembleDebug
```

```sh
# Linux/macOS
cd root-my-huawei-legacy
sh ./gradlew :app:assembleDebug
```

Gereksinimler: JDK 21/25, Android SDK Platform **37**, Build-Tools 36.0.0,
NDK 28.2.13676358, CMake 3.22.1. CI bu adımları
`working-directory: root-my-huawei-legacy` ile koşar. `local.properties` ve
imzalama sırlarını commit etmeyin.

<details>
<summary><b>Release imzalama</b></summary>

Release derlemesi `KEYSTORE_FILE`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`,
`KEY_PASSWORD` ortam değişkenlerini veya `keystore/keystore.properties`
dosyasını bekler; `:app:assembleRelease` kullanın.

</details>

## Sürüm

**1.0 Stable initial Release** — `versionName 1.0.0`, `versionCode 1`.

## Krediler ve kaynak notları

- [BuSung-dev / Root My Galaxy](https://github.com/BuSung-dev/Root-My-Galaxy)
  — orijinal uygulama.
- [rushiranpise / Root My Galaxy Next](https://github.com/rushiranpise/Root-My-Galaxy-Next)
  — upstream fork temeli.
- [xorpix / Root-My-Galaxy-Ultra](https://github.com/xorpix/Root-My-Galaxy-Ultra)
  — bu portun kaynağı (Apache-2.0).
- [diabl0w / DFRoot](https://github.com/diabl0w/DFRoot) — DirtyFrag entegrasyonu.
- [mitschud / DirtyFrag](https://github.com/mitschud/DirtyFrag) — exploit ailesi.
- **M3Q Root / @bklyn_syed** — M3Q payload (kaynak: upstream).
- SusFS, KernelSU / KernelSU-Next / BakaSU / KowSU / SukiSU Nova katkıda
  bulunanları.
- **Port: Mualiy (MuhammedAliTR)** — MatePad Air DBY2-W09 uyarlaması.

---

Lisans: [Apache 2.0](LICENSE). Üçüncü bileşenler kendi şartlarını korur;
provenance/notice dosyalarına bakın.
