# df-DBY2W09 payload iskeleti (P2 bekliyor)

Huawei MatePad Air **DBY2-W09** (kernel `5.4.86-qgki-g34d3f879d760-dirty`)
için DirtyFrag yükleri. **Çevrimdışı**: dosyalar APK'nın içinde taşınır
(`.incbin` ile `libexp.so` gömülür — CMakeLists'teki ko listesi).

## Beklenen dosya adları (kullanıcı spesifikasyonu)

| Dosya | Backend (KernelSuFlavor) |
|---|---|
| `df-DBY2W09-kernelsu.ko` | kernelsu |
| `df-DBY2W09-kernelsu-next.ko` | kernelsu-next |
| `df-DBY2W09-bakasu.ko` | resukisu (BakaSU) |
| `df-DBY2W09-kowsu.ko` | kowsu |
| `df-DBY2W09-sukisu-nova.ko` | sukisu (SukiSU Nova) |

Ayrıca **`dfroot.ko`** (DFRoot LKM: kprobes + UMH + namei) aynı payload
setine girer — P2 çıktısı.

## Durum: PENDING-P2

- Gerçek `.ko` üretimi: depo kökü `docs/09` (offline kbuild reçetesi) +
  device `.config` + vermagic override (`5.4.86-qgki-g34d3f879d760-dirty
  SMP preempt mod_unload aarch64 …`) + Module.symvers CRC.
- `catalog.json` içindeki `df-dby2w09-*` girdileri **iskelettir**
  (`buildState: pending-p2`): cihaz/profil tanıma için hazır, exploit
  seçici (`exp.c` 5.4 ailesi) gerçek .ko geldiğinde bağlanacak.
- `exp.c` / `CMakeLists.txt` bu aşamada **bilinçli olarak değiştirilmedi`
  (geçersiz gömülü bayt = runtime hatası yerine net TODO).

## Referans

- P1 kanıtı: cihaz YAZILABİLİR (docs/08) — write-before-trim canlı.
- P2 kapıları: docs/02 §P2 · P3 zincir: docs/03.
