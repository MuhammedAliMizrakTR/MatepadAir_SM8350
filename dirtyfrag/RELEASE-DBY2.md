# DirtyFrag — MatePad Air DBY2-W09 sürümü

mitschud/DirtyFrag v1.19 çatalı. Farklar: **Huawei MatePad Air DBY2-W09
(HOS 4.2, kernel `5.4.86-qgki-g34d3f879d760-dirty`)** için `dfroot-huawei-5.4.ko`
satırı; **probe-tabanlı ko hedefi seçimi** (dby2.1 — ilk cihaz koşusunun carrier
hatası için); **upstream güncelleme kontrolü kaldırıldı**, GitHub linkleri bu
depoya çevrildi.

## Kurulum
1. ÖNEMLİ: Upstream DirtyFrag APK'sı kuruluysa **önce kaldır** (imza farklı).
2. Bu APK'yı kur (`df.root`).
3. `libksud.so` taşıyan bir SU yöneticisi kur (KernelSU / KernelSU-Next /
   KowSU / BakaSU — Samsung için diabl0w'nun KernelSU'su).
4. Uygulamada SU Manager kartından yöneticini seç → **Run exploit**.

## Uyarılar
- Root **geçicidir**: yeniden başlatınca tamamen kaybolur (kurtarma yolu da bu).
- Cihaz kerneli `5.4.86-qgki` değilse çalışmaz (koşu günlüğü seçimi basar).
- dby2.2: tetikleyici libc.so epoll ailesine taşındı (HOS init iostream kullanmıyor);
  insmod yolları artık 4 kombinasyon denenir (`/dev/dfie0` marker'ı exec-fail gösterir);
  log'da `hook i/4` satırları hangi sitelerin yamalandığını basar.
- dby2.1: ko hedefi artık koşu sırasında probe'lanır — log `ko_target probe i/N`
  satırlarını basar; carrier açılamazsa sıradaki aday denenir.
- `MODULE_SIG_FORCE=y` + `CAP_SYS_MODULE` kapıları cihazda doğrulanmadı;
  koşu günlüğü hangi aşamada durduğunu gösterir (bkz. docs/10).
- Denemeden önce HiSuite yedeğin güncel olsun.

## Kaynak
`dirtyfrag/` dizini (GPL-2.0, upstream LICENSE korunur) — .ko build reçetesi
docs/10'da.
