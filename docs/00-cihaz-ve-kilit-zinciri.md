# 00 — Cihaz ve Kilit Zinciri: DBY2-W09

## Cihaz profili

| Alan | Değer |
|------|-------|
| Model | HUAWEI MatePad Air, **DBY2-W09** (Wi-Fi) |
| SoC | Qualcomm SM8350 Snapdragon 888 4G, Adreno 660 |
| RAM / Depolama | 8 GB LPDDR5 / UFS |
| OS | HarmonyOS 4.2 (Android 12.0 / API 31) |
| Kernel | `5.4.86-qgki-g8be10807c8fe-dirty` (QGKI = Qualcomm GKI 5.4 dalı) |
| Güvenlik yaması | P2024/2025 arası bekleniyor — `ro.build.version.security_patch` ile doğrulanacak (P0) |
| Ekran | 11.5" 2800x1840, 144 Hz |

Kaynak: deviceinfohw DBY2-W09 kaydı; GSMArena; DroidDeck issue #535 (aynı model,
HarmonyOS 4.2 / Android 12 doğrulaması).

## Neden bootloader unlock imkansız?

1. **Huawei resmi politikası:** Unlock kodu dağıtımı Temmuz 2018'de durduruldu.
   Eski rehberlerdeki "unlock code sayfası" çalışıyor değil.
2. **Snapdragon unlock araçları 888'i kapsamıyor:** XDA'daki ücretsiz kalıcı
   unlock aracı (Iqinix) 865/870/778G/680G/8+G1 cihazlarını listeliyor ve
   açıkça *"Do NOT ask me how to unlock any Qualcomm 888 device — these devices
   have been confirmed not to unlock after flashing their ENG ABLS"* diyor.
   Yani ENG ABL flash'ı bile 888'de unlock sonucu vermiyor.
3. **Kirin yöntemleri işe yaramaz:** PotatoNV / test-point / nvpotatto yalnızca
   Kirin yongalarında çalışır; DBY2-W09 Snapdragon'dur.
4. **EDL (9008) yolu DBY2'de kapalı/kanıtlanmamış:** MatePad 11 (DBY-W09, 865)
   rehberlerinde EDL erişimi yalnızca **HarmonyOS 2 / EMUI 12 ve öncesinde**
   yazılımsal olarak mümkün (`adb reboot edl` HOS 3+ 'da yok sayılıyor).
   HOS 4.2'de EDL kapalı. DBY2 için yayımlanmış bir `dbyprog` firehose +
   unlock ABL dosyası da yok (MatePad 11'deki `abl_hw865870unlock.elf` 865/870
   imzalı, 888'de geçerli değil).
5. **Ücretli servisler (DC-Unlocker vb.):** 888 kapsamı doğrulanmamış,
   sonuç garantisi yok; ödeme/güvenilirlik sorunu.

**Sonuç:** Bu cihazda kalıcı root (boot.img patch'lenmiş flash) ve custom
recovery/ROM yolü **kapalı**. OTA ile gelen her güncelleme ABL'yi yeniden
kilitleyebilir ve EDL'i tamamen kapatabilir — HOS 4.2'de zaten kapalı.

## Hayata döndürme seçenekleri (sıralı)

| # | Yöntem | Durum |
|---|--------|-------|
| 1 | **DirtyFrag Legacy (ephemeral root)** — kilitli bootloader'da LPE ile KernelSU late-load | 🔬 Bu deponun hedefi; 5.4 vektörü kaynak-kod düzeyinde incelemeye alındı (`docs/01`) |
| 2 | **CopyFail (CVE-2026-31431)** — aynı sayfa-önbellek sınıfı, 4.14–6.18.21 arası; DFRoot `--primitive` desteği var | ⚠️ Yedek plan; prereq: `algif_aead` + `authencesn` (P0 provası bakar) |
| 3 | **GhostLock (CVE-2026-43499)** — futex-PI UAF; CVE aralığı 5.4'ü kapsıyor, hiçbir 5.4 yaması listelenmiyor | ⚠️ Resmi app 5.4'ü "tasarım gereği" desteklemiyor; S21 FE 5.4.289 portu README-iddiası var |
| 4 | HOS 2'ye HiSuite downgrade + EDL unlock (MatePad 11 yolu) | ❌ DBY2 için unlock ABL'i yok; 888 ENG ABL unlock olmuyor |
| 5 | Ücretli unlock servisi | ❌ 888 kapsamı doğrulanmamış, önerilmez |

## Güvenlik protokolü (her aşamada geçerli)

1. **Yedek önce:** HiSuite yedeği + önemli dosyalar PC'ye. Cihazda yapılan
   hiçbir exploit denemesi yedeğin yerine geçmez.
2. **Log'lar host'ta toplanır** (`adb logcat` relay + `dmesg`): cihaz tarafında
   log yakalama reboot altında ölür.
3. **Açıklanamayan reboot = dur.** Aynı yazmayı tekrarlamak brick'e giden
   yoldur (Jean7z 5.4 raporundaki ders #10).
4. **Kurtarma yolu:** Cihaz kilitli ve EDL kapalı olduğu için yazılımsal brick
   kurtarma sınırlıdır — boot döngüsünde `Ses Azalt` ile fastboot, oradan
   stok boot'a dönüş; veri partition'ı silinerek kurtarma (recovery → factory
   reset). Bu yüzden P1 kanaryası **yalnızca kullanıcının kendi geçici
   dosyasına** yazacak şekilde tasarlandı; sistem dosyalarına ilk yazma P3'te
   ve tek bir hedefle yapılır.
5. **Yalnızca bu cihazda.** Başkasının cihazına yönelik kullanım dışıdır.
