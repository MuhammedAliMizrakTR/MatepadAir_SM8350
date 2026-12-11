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

## 3. Sıradaki adım (P1)

`info` + `xfrm` + `probe.sh` raporları toplandıktan sonra CBC yazma
kanaryası (yalnızca kullanıcının kendi dosyasına) `docs/03-porting-plan.md`
P1 spesifikasyonuna göre eklenir.
