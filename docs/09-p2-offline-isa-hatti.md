# 09 — P2 offline inşa hattı (kanıtlanmış: `testmod.ko`)

> **Durum: `modules_prepare` + dış modül derlemesi ÇALIŞIYOR (2026-12-12).**
> İlk aarch64 .ko'muz üretildi: `testmod.ko` (65568 B, init `-ENODEV`,
> docs/03 adım 5), `modver.py` ile doğrulandı:
> `vermagic: 5.4.300 SMP preempt mod_unload aarch64`, ET_REL/aarch64,
> 0 import (yükleme kapısı izolasyon modülü).

Bu belge, NDK/WSL/flex/bison/apt OLMAYAN bir ortamda kernel modülü
inşa hattının adım adım reçetesidir. Hepsi github/pypi kaynaklı.

## 0. Girdiler

| Girdi | Kaynak | Durum |
|---|---|---|
| Kernel ağacı | `codeload.github.com/aosp-mirror/kernel_common` br. `android12-5.4` (5.4.300) → `/tmp/linux-5.4` | ✓ indirildi |
| Cihaz `.config` | `adb pull /proc/config.gz` (salt-okunur) → gunzip → `make olddefconfig`'siz kconfiglib birleşimi | **BEKLİYOR (kullanıcı)** |
| Cross C derleyici | `zig cc -target aarch64-linux-gnu` (ziglang pypi) + sarmalayıcı `tools/p2/zigcc-wrap.sh` | ✓ |
| Kconfig | `pip install kconfiglib` — flex/bison GEREKMEZ | ✓ |
| `bc` | `github.com/gavinhoward/bc` br. `7.0.3` codeload → `./configure.sh && make && make install` | ✓ `/usr/local/bin/bc` |
| OpenSSL | `codeload github.com/openssl/openssl` br. `openssl-3.0.22` → `./config no-shared no-tests && make build_libs` (`extract-cert`/`sign-file` için) | ✓ `/tmp/openssl30` |
| dtc üretilmiş kaynaklar | flex/bison yok → **stub** (`dtc-lexer.lex.c`, `dtc-parser.tab.c/.h`) + sahte `.cmd` dosyaları; dtc hiç çalıştırılmaz | ✓ |

## 1. Kconfig hattı (flex/bison'siz)

```python
# srctree=. CC=gcc ARCH=arm64 SRCARCH=arm64
kconf = kconfiglib.Kconfig('Kconfig')          # env şart: srctree/CC/ARCH/SRCARCH
kconf.load_config('.config')                   # cihaz config.gz veya defconfig
kconf.write_autoconf('include/generated/autoconf.h')
# + include/config/auto.conf (CONFIG_ satırları) + auto.conf.cmd (boş)
```

Zaman disiplini: **`.config`'ten SONRA** `auto.conf`, `auto.conf.cmd`,
`autoconf.h` dokun — yoksa make `syncconfig` (kconfig/flex) çağırır.

## 2. Make çağrısı (kanıtlanmış komut)

```sh
make ARCH=arm64 modules_prepare \
  HOSTCC=gcc LLVM_IAS=1 \
  CC='/tmp/zigcc-wrap.sh' LD='/tmp/zigcc-wrap.sh' \
  AR='python3 -m ziglang ar' \
  OBJCOPY='python3 -m ziglang objcopy' \
  OBJDUMP='python3 -m ziglang objdump' \
  CRYPTO_CFLAGS='-I/tmp/openssl30/include' \
  CRYPTO_LIBS='/tmp/openssl30/libcrypto.a -lpthread -ldl'
```

- `LLVM_IAS=1` → Makefile `CLANG_FLAGS += -no-integrated-as` atlanır
  (yoksa zig dış x86 `as`'e düşer: `-EL` hatası).
- `NM`/`READELF` gerekmedi (bu yolda çağrılmıyor).
- `setlocalversion: auto.conf Syntax error` UYARISI zararsız (sh source
  deneniyor, boş/bozuk .cmd geçişi).

## 3. `zigcc-wrap.sh` neyi düzeltir (hepsi denendi, hata → çözüm)

| # | zig cc quirk | Çözüm |
|---|---|---|
| 1 | `-print-file-name=include` → literal `include` döndürür → kernel yanlış `-isystem` alır → `offsetof` bulunamaz | gerçek builtin dizin döndürülür |
| 2 | `-Wp,-MMD,x` + `-S` → **RC=0 ama .s yazılmaz** | `-S` modunda dep'ler atılır, minimal `<çıktı>: <kaynak>` .d yazılır (fixdep için) |
| 3 | GNU ld emülasyon bayrakları (`-maarch64linux` vb.) clang tarafından reddedilir | tamamen at (lld hedefi `-target` ile belli) |
| 4 | Ham ld bayrakları (`-soname=`, `--hash-style=`, `--build-id`, `-n`, `-Bsymbolic`) clang sürucusu tarafından tanınmaz | `-Wl,` ile geçirilir |
| 5 | `zig objdump -R` tanımaz → vdso reloc kontrolü hata basar | zararsız (boş çıktı = kontrol geçti) |

## 4. Dış modül (kanıt)

```sh
# testmod.c: init → -ENODEV; hiç import yok (pr_err bile yok)
make ARCH=arm64 M=$PWD modules   # aynı make değişkenleri
# → LD [M] testmod.ko  (65568 B)
python3 tools/p2/modver.py testmod.ko   # vermagic + modinfo + UND doğrulama
```

## 5. Sırada ne var (P2 kapısı)

1. **Cihaz `.config`** → `MODVERSIONS=y`, `MODULE_SIG_FORCE=y`,
   `CONFIG_HZ` (250?), tam sembol seti — kullanıcıdan `config.gz`.
2. **Vermagic override**: UTS_RELEASE → `5.4.86-qgki-g34d3f879d760-dirty`
   (`LOCALVERSION`/`UTS_RELEASE` üretimi) + `SMP preempt mod_unload aarch64`
   bayrakları config'den zaten gelir.
3. **`__versions` CRC'leri**: gerçek dfroot.ko sembol import edince
   (kprobes/UMH) modpost CRC ister → `Module.symvers` gerekir (tam derleme
   ya da cihaz .ko cross-check — bkz. `modver.py` + docs/02 kapısı).
4. **Cihaz testi**: `testmod.ko` → `adb push` + `insmod` (root gerekmez? —
   hayır, insmod root ister; yükleme kapısı testi ancak P3 zinciriyle
   koşulur; şimdilik offline doğrulama = derleme + ELF denetimi).

## 6. Bilinen sapmalar / notlar

- Dep izleme `-S` modunda kapalı (tek-atlık taze build'de makul).
- `SYSTEM_TRUSTED_KEYRING` defconfig'ta `y` → openssl ile aşıldı
  (devre dışı bırakmak yerine — cihaz config'inde de `y` gelebilir).
- `extract-cert`/`sign-file` statik `libcrypto.a` ile bağlanır.
- vdso `.so` (strip edilmiş) bu yolda üretilmez — `modules_prepare` için
  gerekmez (`vdso.so.dbg` + offsets yeterli).
