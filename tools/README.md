# tools — P0 Cihaz Provası

Windows adımlarının tamamı: [`docs/04-windows-pc-adimlari.md`](../docs/04-windows-pc-adimlari.md)

| Platform | Host provası | Native önden-dinleme |
|----------|--------------|----------------------|
| Windows | `tools\probe.bat` (PowerShell: `probe.ps1`) | `tools\dfcanary\push_and_run.bat` (hazır `dfcanary-arm64`) |
| Linux/macOS | `tools/probe.sh` | `tools/dfcanary/build.sh` + `push_and_run.sh` |

## 1. Host provası (okumalı, risksiz)

```bash
tools/probe.sh              # tek cihaz
tools/probe.sh <serial>     # çoklu cihaz
# Windows: tools\probe.bat   (aynı kapsam, PowerShell)
```

Cihazda yalnızca okuma yapar; rapor `reports/probe-<zaman>.txt` dosyasına
yazılır (git'e alınmaz — cihaza özel veri içerir).

Kapsadığı kapılar: kimlik/SPL, `/proc/config.gz` anahtarları (INET_ESP,
XFRM_USER, USER_NS, CRYPTO_AUTHENC/ECHAINIV, CRYPTO_USER_API_AEAD=algif_aead,
AF_RXRPC, KPROBES, MODULE_SIG_FORCE, MODULE_FORCE_LOAD, MODVERSIONS, CFI,
FUTEX_PI …), `kptr_restrict`/`dmesg_restrict`/`modules_disabled`, kallsyms
sembol varlığı, `/vendor/lib/modules/*.ko` listesi + **vermagic** (P2
ham maddesi), `service check ipsec`, `crash_dump64`, hook hedefi .so'ları,
userns denemesi.

## 2. Native önden-dinleme (dfcanary)

```bash
tools/dfcanary/build.sh          # NDK varsa static arm64, yoksa host smoke-test
tools/dfcanary/push_and_run.sh   # cihaza it, info + xfrm modlarını çalıştır
```

| Mod | Ne yapar | Risk |
|-----|----------|------|
| `info` | unshare, NETLINK_XFRM, AF_ALG (`authencesn(hmac(sha256),cbc(aes))` = CopyFail prereq), AF_RXRPC, raw ESP socket, config.gz, kallsyms | yok (sadece socket/open) |
| `xfrm` | izole `user+net` namespace'inde loopback up + **XFRM IN policy + ESP SA (cipher-only `cbc(aes)`)** kurulumu | yalnızca kendi netns'i; sistem ağına dokunmaz |

`xfrm_NEWSA` sonucu yorumlanışı:

- `PASS` → çekirdekte `esp4` + `echainiv(authenc(digest_null,cbc(aes)))`
  zinciri hazır → DirtyFrag yazma primitivinin ön koşulu var (P1'e geç).
- `errno=93 (EPROTONOSUPPORT)` → ESP/xfrm tipi kayıtlı değil
  (`CONFIG_INET_ESP` yok veya `esp4` modülü değil) → P0 raporunda
  `CONFIG_INET_ESP`/`/sys/module/esp4` ile çapraz doğrula.
- `errno=22 (EINVAL)` → SA çerçevesi kabul edilmiyor, alg eksik olabilir →
  `CONFIG_CRYPTO_AES/CRYPTO_CBC` kontrolü.

## 3. P1 CBC yazma motoru (p1canary)

```bash
tools/p1canary/build.sh                 # host gcc + arm64 zig
tools/p1canary/p1canary --selftest      # v5.4 esp_input simülatörü, 10/10
```

| Mod | Ne yapar | Risk |
|-----|----------|------|
| `--selftest` | AES-256 KAT, IV formülü (1000 vektör), paket düzeni, SPI/replay kapıları, vulnerable/patched kernel modeli, write-before-trim | yok (saf hesap) |
| `--write FILE OFF HEX` | Tek 16 B CBC yazması: pread → IV → vmsplice/splice → doğrulama (SA port/spi/key gerekir) | yalnızca belirtilen dosya; P1 kanaryası |
| `--verify FILE OFF HEX` | Doğrulama only | yok |

SA kurulumu (encap socket + SPI + transform) Android `IpSecManager` ile
yapılır — **public API 28+, izin gerekmez**; detay `docs/06`.

## 4. Test APK + test paketi (alpha 0.1)

* **APK**: `tools/p1test/out/P1Test-alpha-0.1.apk` — tek Activity,
  ekranda selftest + IpSecManager SA canary sonucu, rapor dosyası ve
  `P1TEST` logcat etiketi. İmza: rastgele RSA-2048 (v1/JAR, saf Python
  PKCS7). Detay `docs/07-test-apk-ve-alpha-01.md`.
* **Yazıcılar**: `tools/p1test/pytool/` — `dex.py` (DEX035, sıfırdan),
  `axml.py` (binary manifest), `appdef.py` (kaynak), `signv1.py`,
  `build_apk.py`, `verify_apk.py` (24 kontrol: parse + openssl PKCS7 +
  tamper). Bağımlılık: `androguard`, `pyaxmlparser`, `jdk4py`,
  `cryptography`.
* **Test paketi**: `tools/tests/run_tests.sh` → 11 test (selftest,
  stress 50k, zig arm64, dfcanary, DEX roundtrip, APK derin verify,
  bayt-tekrar üretilebilirlik) → `reports/host-test-report.txt`.
* **adb raporu**: `tools/p1test/collect_adb_report.sh` / `.bat` →
  `reports/p1test-device-report.txt`.

## 5. Sıradaki adım

Cihaz elde olduğunda: `collect_adb_report.*` → APK kur → SONUC satırı
(PASS = vulnerable). `p1canary --write` cihazda `PASS` bastığında P2'ye
(5.4.86 LKM) geçilir. Yamlı bulunursa HOS 3.0 dönüşü + yeniden tarama
(aktif sürüm sonuçları bağlayıcıdır).
