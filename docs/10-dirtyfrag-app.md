# 10 — DirtyFrag fork hattı (mitschud app + MatePad Air 5.4 modülü)

> **Durum: uygulama entegre edildi, 5.4 modülü derlendi (offline), CI hattı hazır (2026-12-13).**
> Yön kararı (kullanıcı): "boşver bu app'i — direk DirtyFrag'i kullan, sadece MatePad Air için
> çalışan kernel .ko'yu içine koy (P1 alpha kazanımlarıyla)". Eski `root-my-huawei-legacy` portu
> `arena/50156882-matepadair-sm8350` dalında kalır; bu dal onu RAZOR ETMEZ.
> **Sonraki ayrı görev:** helper destekli "root before first unlock" uygulaması (ertelendi, onaylı).

## 0. Ne yapıldı (özet)

| Adım | Durum |
|---|---|
| `dirtyfrag/` = mitschud/DirtyFrag `master` (v1.19, GPL-2.0, LICENSE+README korunur) vendor | ✓ |
| `app/src/main/jni/ko/dfroot-huawei-5.4.ko` — 10,872 B, offline derleme (§2) | ✓ |
| `exp.c` `.incbin` + `ko_select.h` tablo satırı `{kmi=12, 5, 4}` | ✓ |
| `tests/ko_select_test.c` +4 vaka → **22/22 host test yeşil** | ✓ |
| `CMakeLists.txt` KO_FILES +1 | ✓ |
| versionCode 37 / versionName `1.19-dby2` + CHANGELOG `## 1.19-dby2` | ✓ |
| `app/keystore.jks` (PKCS12, parola `dirtyfrag`, p1test kimliğinden) commited | ✓ |
| `.github/workflows/dirtyfrag-app.yml` (ko-select test + assembleRelease + tag→release) | ✓ |

## 1. Neden tek satır yeter

`select_ko_image()` kernel çiftine (major.minor) **kesin filtre** uygular; cihaz
`5.4.86-qgki-...` → tabloda 5.4 yoktu → "Unsupported kernel 5.4". Yeni satır 5.4 hattında
**tek** aday olduğundan `kmi` yanlış okunsa bile (property fallback) modül seçilir.
`kmi=12`: HOS 4.2 = Android 12 → `ro.build.version.release = 12`.

## 2. dfroot-huawei-5.4.ko derleme kaydı (kanıtlanmış komutlar)

Kaynak: upstream `lkm/dfroot.c` (dokunulmadı). Ağaç: `aosp-mirror/kernel_common`
`android12-5.4` (5.4.300) → `/tmp/linux-5.4`. Reçete: docs/09 + aşağıdaki farklar.

1. **Config (kconfiglib):** `gki_defconfig` taban + frag: `MODULES=y MODULE_UNLOAD=y
   MODULE_SIG=n MODVERSIONS=n SYSTEM_TRUSTED_KEYRING=n INTEGRITY=n IMA=n FS_VERITY=n
   CFG80211=n MAC80211=n DM_VERITY=n DEBUG_INFO=n`. NOT: `SYSTEM_TRUSTED_KEYRING`
   `FS_VERITY/CFG80211/DM_VERITY` üzerinden `SYSTEM_DATA_VERIFICATION` select'iyle geri
   geliyor — hepsini kapatmadan `y` kalıyor (openssl derlemesini gerektiriyordu).
   dtc için stub: `scripts/dtc/dtc-lexer.lex.c` (yyin/yylloc globals + yylex),
   `dtc-parser.tab.c/.h`, `.l/.y` silinir. `scripts/extract-cert` artık derlenmez
   (KEYRING=n).
2. **Vermagic override** — iki parça:
   - `include/linux/vermagic.h` L25: `MODULE_VERMAGIC_MODVERSIONS ""` → `"modversions "`
     (cihaz kerneli MODVERSIONS=y → kendi VERMAGIC_STRING'inde token VAR; bizim modülde
     `__versions` YOK → kernel CRC kontrolünü atlar: "Not required to have versions").
   - `make ... KERNELVERSION='5.4.86-qgki-g34d3f879d760-dirty'` + `scripts/setlocalversion`
     → `exit 0` + `include/generated/utsrelease.h` elle yazılır (regen aynı içerik üretir).
   - Sonuç (modver.py ile doğrulandı):
     `vermagic: 5.4.86-qgki-g34d3f879d760-dirty SMP preempt mod_unload modversions aarch64`
3. **Derleme:**
   ```sh
   make -C /tmp/linux-5.4 ARCH=arm64 M=/tmp/dfko modules HOSTCC=gcc LLVM_IAS=1 \
     CC=/tmp/zigcc-wrap.sh LD=/tmp/zigcc-wrap.sh AR='python3 -m ziglang ar' \
     OBJCOPY='python3 -m ziglang objcopy' OBJDUMP='python3 -m ziglang objdump' \
     CFLAGS_MODULE='-DMODULE -g0' KERNELVERSION='5.4.86-qgki-g34d3f879d760-dirty'
   ```
   `CFLAGS_MODULE=-g0` ŞART (5.4 her modüle `-g` basıyor; yoksa 76 KB, ile 10.9 KB).
4. **Doğrulama:** `tools/p2/modver.py` → ET_REL ✓, `__versions: 0` ✓, UND=6
   (`printk, register_kprobe, unregister_kprobe, snprintf, __stack_chk_fail,
   __stack_chk_guard` — 5.4 GKI'da exportlu), license GPL, description DFRoot LKM.
   Boyut ailesi: upstream .ko'lar 10.1–14.5 KB.

## 3. Yükleme zinciri ve AYAKTA KALAN kapılar (cihaz verisi bekleyen)

Zincir (upstream, değişmedi): app (uid 10xxx) → ESP/UDP page-cache yazma primitifi
(CVE-2026-43284; P1'de DOĞRULANDI: 40 B ESP-in-UDP, offset 16, 64×0x5A dozimetri) →
crash_dump64 dosyasına splicehelper → orphan crash → crash_dump64 (root uid) → libc++
`basic_ostream::sentry` hook shellcode → vendor `.so` (ko_target: libbinderdebug.so /
libstagefrighthw.so / libstagefright_aidl_bufferpool2.so — **en büyüğü seçilir**;
10.9 KB modülümüz en küçük modüldür) → `finit_module` → `dfroot.ko` init:
selinux_state→permissive + kprobe-ÇÖZÜMLÜ semboller + UMH `u:r:init:s0` bootstrap →
ksud (SU yöneticisinin libksud.so'sundan) → kök.

| Kapı | Cihaz verisi | Durum |
|---|---|---|
| Yazma primitifi | P1 PASS (2026-12-12, docs/08) | ✓ |
| vermagic | /proc/version'dan türetildi (§2) | ⚠️ tam eşleşme cihazda görülecek; uyumsuzsa kernel logu bekleneni basar |
| MODVERSIONS CRC | `__versions=0` → yapısal bypass | ✓ |
| `MODULE_SIG_FORCE=y` | config.gz: y | ⚠️ **unsigned .ko reddedilir.** 5.4'te parametre `module_param(sig_enforce, bool_enable_only, 0644)` — yani FORCE altında sysfs'ten `0` yazmak `-EROFS` (kilit VAR, doğrulandı: `kernel/module.c:272-273`, 5.4.300 ağacı). Tek kalan yazılım yolu = kernel-bellek yazması (page-cache primitifi bunu VERMEZ) veya **başlangıç-öncesi SELinux policy yaması** (§5). Koşu günlüğü bu adımda durursa kapı budur. |
| `CAP_SYS_MODULE` | init CapBnd bilinmiyor (docs/05 Bölüm K bekleniyor) | ⚠️ crash_dump64 context'i Samsung'da çalışıyor (upstream ampirik); Huawei'de aynı mı bilinmiyor |
| SELinux (HOS) | policy okunamadı | ⚠️ modül SELinux'u permissive yapar; ÖNCESİ zincir adımları (crash_dump→shellcode) HOS policy'sine tabi |

> **5.4 sig_enforce notu (ağaçtan doğrulandı, 2026-12-13, 5.4.300):** `kernel/module.c`
> L272-273: `static bool sig_enforce = IS_ENABLED(CONFIG_MODULE_SIG_FORCE);
> module_param(sig_enforce, bool_enable_only, 0644);` — `bool_enable_only` setter'ı
> true→false'a İZİN VERMEZ (`-EROFS`). FORCE=y cihazda sysfs yolu ÖLÜ. Ayrıca
> `MODULE_INIT_IGNORE_VERMAGIC/MODVERSIONS` bayrakları imza kontrolünü atlamaz
> (`try_to_force_load` için `CONFIG_MODULE_FORCE_LOAD` gerekir — cihazda yok).

## 4. Kullanım (PC'siz)

1. Upstream APK kuruluysa KALDIR (imza farklı; bu fork p1test kimliğiyle imzalı).
2. `DirtyFrag-v<tag>-dby2.apk` kur → SU yöneticisi (libksud.so'lu) kur → manager seç → Run exploit.
3. Koşu günlüğü aşamaları basar: `patch: crash_dump64 <- splicehelper` → `patch: <vendor.so> <- dfroot.ko` → `libc++: loading custom module` → `kernel module: launching bootstrap` → `bootstrap: ...` markers (`/dev/df`, `/dev/dfm0`, ...). Takılan aşama = yukarıdaki kapı tablosundaki ad.

## 5. Sonraki görev (onaylı, ertelendi): helper destekli "root before first unlock"

İki somut yol, ikisi de page-cache primitifiyle (cihazda ✓) beslenir:

1. **Policy-patch + soft reboot (en gerçekçi):** primitive ile
   `/system/etc/selinux/precompiled_sepolicy` dosyasının page-cache'ine minimal
   izin-seti yazılır (`allow crash_dump module_load` vb.) → soft reboot → init yeni
   policy'yi yükler → zincir tamamlanır → dfroot.ko yüklenir. Policy değişikliği
   kalıcı dosya yaması DEĞİL (page-cache) → reboot'ta aslına döner (geri alma yolu).
   "İlk kilit açmadan önce root" hedefiyle aynı kapıdan girer.
2. **Kernel-bellek yazması:** sig_enforce bool'unu (kallsyms adresi; root+KALLSYMS_ALL=y)
   çevirmek — ancak mevcut primitive dosya page-cache yazar, kernel .data yazamaz;
   ayrı bir kernel-yazma primitifi gerektirir (bilinen vektör yok — araştırma maddesi).

Bu uygulama AYRI bir app olacak (helper destekli); bu fork koşu günlüğüyle hangi
aşamada durduğunu raporlayıp yukarıdaki veriyi toplar. (Kullanıcı onayı: "daha sonra
helper destekli root before first unlock app'i yazarız ok?")
## 6. Cihaz testi 1 (2026-12-13) — sonuçlar ve carrier fix (1.19-dby2.1)

İlk cihaz koşusu (DBY2-W09) logu üç şeyi KANITLADI, bir şeyi KIRDı:

| Aşama | Log kanıtı | Sonuç |
|---|---|---|
| Yazma primitifi | `patched 1408 bytes to /apex/com.android.runtime/bin/crash_dump64` (verify dahil) | ✓ **CVE-2026-43284 gerçek cihazda çalışıyor** |
| 5.4 modül seçimi | vendor release=11 misread → `android11 is not a module for kernel 5.4 (1 candidate) - taking the nearest one` → `Using KMI: android12-5.4` | ✓ tek-aday 5.4 satırı tam planlandığı gibi davrandı |
| ko hedefi (carrier) | `read_vendor at 0x0 got 0 bytes: open vendor file failed or read returned < 16 bytes` | ✗ **crash_dump64 köprüsü `/vendor/lib64/libbinderdebug.so`'yu açamadı/okuyamadı** (HOS SELinux engeli YA DA boş stub — log ikisini ayırt etmez) |

**Fix (dby2.1):** `detect_ko_target()` tek-adaydı ve carrier'ı hiç sınayıp doğrulamadan
kullanıyordu. Yerine **çok-adaylı + probe-tabanlı** seçim:

1. upstream 3 vendor lib (Samsung'da ilk sırada geçer — hiçbir şey onları exec etmez),
2. `/vendor/lib64` enumerasyonu (app readdir başarılıysa; boyut desc, ko boyutu filtresi),
3. **app'in KENDİ açtığı system dosyaları (`use_helper=0`)**: ART/runtime APEX araçları
   (oatdump64, dexdiag, profman, dexdump) → toybox → cat — DBY2-W09'da KANITLANAN sınıf
   (crash_dump64 aynı yolla yazıldı).

Probe = no-op roundtrip: 16 byte oku (finit_module'in kullanacağı kanaldan) → aynı 16
byte'ı `patch_file_cbc` ile geri yaz → tekrar oku → karşılaştır. İçerik değişmez, sayfa
kirlenir; carrier açılabilirlik + yazılabilirlik kanıtlanır. Boyut filtresi (`>= ko`)
boş-stub sınıfı hatalarını da keser. `setup()`'taki statik seçim `patch_ko`'ya taşındı;
ko yolu artık shellcode'un okuduğu libcxx blob slotuna aday başına yazılıyor.

**dby2.1'deki diğer değişiklik:** `checkForAppUpdate()` (mitschud releases/latest sorgusu +
"Update" pill'i orijinal uygulamaya yönlendiren mesaj) KALDIRILDI; pill + About "Open GitHub"
satırı `MuhammedAliMizrakTR/MatepadAir_SM8350`'e çevrildi.

**Bir sonraki cihaz koşusunda beklenti:** vendor probeleri fail → system adayları probe'dan
geçer (app-openable sınıf kanıtlandı) → `patch: <apex-araç> <- dfroot.ko` → chain devam.
Takılırsa log'daki `ko_target probe i/N` satırları hangi adayın hangi kanalda düştüğünü
gösterir.
## 7. Cihaz testi 2 (2026-12-13, dby2.2) — tetikleyici analiz ve epoll fix

**Run 2 (dby2.1) logu — zincir neredeyse bitti:**
`ko_target: 16 candidate(s)` → adaylar sırayla probe → `libbinderdebug` boş çıkınca boyut
filtresi eldi → enumerated en büyük `/vendor/lib64/libGLESv2_adreno.so` (4.5MB, **via
crash_dump64**) → `patched 16 bytes` + `probe OK` → **`patched 10880 bytes` (ko carrier
YAZILDI, verify ✓)** → libc++ shellcode+trampoline ✓ → `Triggering hook...` → 10 sn
marker YOK → `EXPLOIT FAILED: CHECK LOGCAT & DMESG`.

**Kök neden (kod analizi):** shellcode yalnız `uid==0 && gettid()==1` iken çalışır ve
`/vendor/bin/insmod`'u `u:r:vendor_modprobe:s0` bağlamında exec'ler. Samsung'da orphan
exit'i OneUI init'in iostream loglamasını tetikler → init ana thread'i yamalı libc++
sayfasındaki `ostream::sentry`'ye girer → payload ORADA yanar. **HOS init iostream
kullanmıyor** → hook hiç yanmadı (log: hiçbir marker yok — yazma primitifi, carrier,
shellcode hepsi verify ✓ ama tetik ölü).

**dby2.2 fix'leri:**
1. **Hook adayları:** `/system/lib64/libc.so :: epoll_pwait` → `epoll_wait` → (Samsung
   yolu korunur) libc++ sentry → libbase LogMessage. Page-cache yazımı **in-place** olduğu
   için ÇALIŞAN init, kendi libc.so sayfası yamalanınca bir SONRAKİ `epoll_wait` çağrısında
   trambolini görür; orphan exit init'i uyandırıp loop'a geri sokar → ~1 sn içinde ateş.
2. **PC-relative koruması:** yerinden edilen ilk instruction slack içinde tekrar
   çalıştırılır — tailcall `B`/ADRP/literal load olan site reddedilir, sıradaki adaya geçilir.
3. **Çoklu hook + restore:** her hook kendi `PatchRestore`'unu tutar (max 8); `/dev/df`
   mutex çoklu hook'u güvenli kılar (ilk ateş kazanır).
4. **insmod fallback zinciri (shellcode):** (vendor_modprobe, /vendor/bin/insmod) →
   (init, /vendor/bin/insmod) → (init, /system/bin/insmod) → (vendor_modprobe,
   /system/bin/insmod); hepsi fail → `/dev/dfie0` marker (exec yolu yok ≠ kernel reddi).
5. PAC/BTI notu: parser PACIASP/BTI ön sözlü atlayıp hook'u +4'e koyar — PACIASP yerinde
   çalışır (lr imzalanır ✓), BTI landing pad yerinde kalır (indirect çağıranlar ✓), shellcode
   giriş/jmpback doğrudan `B` (BTI denetimi yok ✓). `movl` alias'ı label-aritmetiğini
   reddettiği için ctx uzunlukları ADR/SUB ile runtime'da hesaplanır.

**Run 3 (dby2.2) beklenti:** hook log satırları (`hook i/4: ...`) → carrier zaten yazılı →
init'in ilk `epoll_wait` dönüşünde `/dev/df` → dfm0 → bootstrap zinciri. `/dev/df` VAR ama
dfm0 YOK = insmod/çalıştı ya da kernel module yükü reddetti (MODULE_SIG_FORCE kapısı) —
dfie0 yokluğu exec'in başarılı olduğunu gösterir → sıradaki adım docs/10 §5.1 policy-patch.
