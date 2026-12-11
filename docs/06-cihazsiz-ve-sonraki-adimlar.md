# 06 — Cihazsız Geliştirme: dfcanary Sonuçları, Zincir Çözümlemesi, P1 Planı

Bu belge, kullanıcının son cihaz oturumunda toplanan probe v2 + dfcanary
çıktılarının analizini, referans DFRoot kodunun çözümlemesini ve cihaz olmadan
kurulan "simülasyon" tezgâhını içerir.

## 1. dfcanary raporu çözümlemesi (2026-12-11)

| Test | Sonuç | Yorum |
|------|-------|-------|
| `proc_config_gz` | **PASS** | config.gz okunabilir — kapı açık |
| `kallsyms_okunabilir` | FAIL (EACCES) | Beklenen: shell sembol göremez. LKM tarafı **kprobe-by-name** ile çözer (dfroot.c stratejisi) — sembollere shell'den ihtiyaç yok |
| `unshare_userns_netns` | FAIL (EPERM) | **Shell'de yetkisiz userns kapalı** (muhtemelen `max_user_namespaces=0` Huawei sertleştirmesi). **Ölümcül değil:** DFRoot **hiç unshare etmez** — SA'yı system_server üzerinden kurar (aşağıda §2). Etkilenen yalnızca "netns üzerinden kolay test" yolu |
| `netlink_xfrm_socket` | FAIL (EACCES) | Beklenen: CAP_NET_ADMIN yok. SA kurulumu binder ile yapılır, netlink gerekmez |
| `alg_*` (AF_ALG) | FAIL (EACCES) | CopyFail (CVE-2026-31431) zaten config'den ölü (`# CRYPTO_USER_API_AEAD`) — bu test o yolu teyit etti |
| `af_rxrpc` | FAIL | Config'den ölü (`# AF_RXRPC`) — teyit |
| `raw_socket_ipproto_esp` | FAIL (EPERM) | Beklenen; ham socket'a gerek yok |
| `xfrm` modu: `netns_kurulumu` | FAIL (EPERM) | unshare bağımlısı → beklenen; **`xfrm_NEWSA_esp_cbc` hiç çalışmadı** |

**Sonuç:** Hiçbiri DirtyFrag'un tek geçerli yolunu (ESP + IpSecManager SA)
kapatmıyor. dfcanary'nin netns yolu shell'de kapalı; P1 SA'yı **binder**
tarafından kuracağız. `xfrm_NEWSA_esp_cbc` canlı testi SA kurulunca P1'in
parçası olarak tekrar koşulacak (aynı canary paketleri aslında bunu da yapar).

## 2. DFRoot zincirinin çözümlemesi (referans kod okundu, kopyalanmadı)

`reference/DFRoot` (GPL-2.0, yalnızca anlama amaçlı) — olgular:

**Java (`ExploitRunner.java`):**
1. `IpSecManager.openUdpEncapsulationSocket()` → sistem sahipliğinde UDP encap
   socket (FD binder'dan gelir).
2. `allocateSecurityParameterIndex(loopback)` → SPI.
3. `IpSecTransform.Builder(ctx).setEncryption(IpSecAlgorithm(CRYPT_AES_CBC,
   aesKey[32])) .setIpv4Encapsulation(encapSock, senderPort)
   .buildTransportModeTransform(loopback, spi)` → **inbound SA**.
4. Native binary'ye `--encap-port --sender-port --spi --aes-key` geçirilir;
   transform kapatılmadan binary çalışır.

**İzin gerçeği:** `IpSecManager` **public API 28+** ve bu çağrılar için izin
gerektirmez (resmi reference + kamuya açık saldırı yazıları: "no special
permission"). Yani SA kurulumu herhangi bir uygulama context'inden — hatta
`app_process` ile shell uid'den — yapılabilir. Tek gereken bir `Context`
(`ActivityThread.systemMain()` hilesi) ve **FD alabilen bir süreç**
(`service call` bunu yapamaz → ölü yol).

**Native (`exp.c`):**
- Paket: `[SPI 4][Seq 4][IV 16][dosya bloğu 16] = 40 B` UDP payload'u.
- `vmsplice(hdr 24)` + `splice(dosya 16)` + `splice(pipe→udp 40)` — dosyanın
  sayfa-önbellek sayfası doğrudan skb frag'ine bağlanır (zero-copy).
- `IV = AES-256-ECB-DEC(key, mevcut) XOR istenen` — birebir bizim spec.
- **AES-256** (32 B anahtar) kullanılıyor (AES-128 değil).
- Her 16 B blok ayrı paket, `seq` artar (anti-replay penceresi).
- Vendor dosya okuması `crash_dump64`'e patch'lenmiş `splicehelper` ile
  yapılır (shell vendor dosyayı okuyamaz — bizim cihazda da doğrulandı).
- Hedefler: `crash_dump64` (sistem, okunabilir) → `libc++.so`/`libbase.so`
  hook (init context) → orphan process → `dfroot.ko` → `/dev/df*` marker →
  ksud.

**Bizim port için farklar:**
| Fark | Etki |
|------|------|
| DFRoot ko seçici `uname`'da "android" KMI bekler; bizim `5.4.86-qgki-...` GKI değil | Kendi 5.4.86 LKM'imiz (P2), KMI seçici devre dışı |
| `MODULE_SIG_FORCE=y` + force-load yok | `sig_enforce` kökten yazılmalı (Bölüm K verisi bekleniyor) |
| Shell vendor `.ko` okuyamaz (doğrulandı) | splicehelper köprüsü şart — DFRoot ile aynı yaklaşım |
| CFI_CLANG + SCS | Kernel text patch yasak; LKM data-only + UMH |

## 3. Bu tur inşa edilen: `tools/p1canary` (simülatör + yazma motoru)

Cihaz olmadığında "çekirdeği simüle et" talebine cevap: v5.4 `esp4.c`
kaynak-kanıtlarının (skip_cow `:726-730`, trim `:534-571`, done2 `:579`)
birebir modellendiği taşınabilir C motoru:

- **AES-256** (FIPS-197; sbox çalışma anında GF(2⁸) tersinden üretilir),
- `compute_iv()` + 40 B paket kurucu,
- `sim_esp_input()`: SPI/replay kapıları, CBC decrypt, write-before-trim
  analizi, **vulnerable vs patched(backport) kernel modu**,
- cihaz modu: gerçek `vmsplice/splice` yoluyla tek blok yazma + doğrulama.

**Host selftest: 10/10 PASS** (FIPS-197 KAT encrypt+decrypt, 1000 rastgele IV
vektörü, düzen, kapılar, vulnerable/patched ayrımı, 2 blok CBC chain, düşman
trailer = write-before-trim, 3 paketlik oturum).

Bu turda selftest bir **belge hatasını da yakaladı**: docs/01'deki
"`24 % 16 == 0`" iddiası yanlıştı (24 % 16 = 8) — düzeltildi: hizalama
gerekmiyor, şart cipher uzunluğunun 16 katı olması.

```bash
tools/p1canary/build.sh && tools/p1canary/p1canary --selftest
```

## 4. P1 cihaz protokolü (sıradaki cihaz oturumu)

1. **HiSuite yedeği** (zorunlu).
2. **SA kurulumu** (§5) → encap port + SPI + AES-256 anahtarı.
3. Cihaza it: `p1canary-arm64`, boş bir test dosyası
   (`/data/local/tmp/p1.bin`, 64 B desen).
4. `p1canary --encap-port P --sender-port P --spi N --aes-key HEX \
   --write /data/local/tmp/p1.bin 16 <HEX32>`
5. **PASS** → CVE yerinde → P2 (LKM)'e geçilir.
   **FAIL (PATCHED)** → Huawei geri taşıdı → yedek yol: CopyFail config'den
   öldü → **GhostLock (CVE-2026-43499, FUTEX_PI=y ✓)** araştırılır.

## 5. SA kurulumu: dex/apk hattı (github releases — sandbox erişimine uygun)

Cihazda kod çalıştırmak için tek engel: bir Android context'inde SA kuracak
kod. `service call` FD geçemediğinden, hat şu (yalnızca github.com'dan
indirilebilir parçalar):

1. **Temurin JDK** (adoptium/temurin*-binaries releases) → `java`/`keytool`.
2. **smali** (google/smali releases) → `classes.dex` (javac gerekmez).
3. **apktool** (iBotPeaches/Apktool releases, aapt2 paketli) → binary manifest.
4. **uber-apk-signer** (patrickfav/uber-apk-signer releases) → v1+v2 imza.
5. `adb install` → uygulama: encap socket + SPI + transform kur, native
   `p1canary`'yi fork+exec ile çalıştır, kapat.

APK'sız alternatif: `app_process` + dex; `Context` için
`ActivityThread.systemMain()`. Açık soru (cihazda 10 sn'lik deney): IpSecService
`callingPkg`/app-op kontrolü shell uid'de tutar mı — tutmazsa APK yolu
kullanılır (normal APK izin sorunu yaşamaz).

## 6. Durum

| Fase | Durum |
|------|-------|
| P0 probe + dfcanary | ✅ tamam (config, hedefler, kapılar) |
| P1 CBC yazma motoru + simülasyon | ✅ host'ta kanıtlandı (10/10); cihazda SA bekliyor |
| P1 SA kurulumu (dex/apk hattı) | 🔨 sıradaki inşa |
| P2 LKM (5.4.86, sig_enforce kapısı) | ⏳ Bölüm K verisi + P1 PASS sonrası |
| P3 ksud entegrasyonu | ℹ️ KernelSU-Next kurulu; `libksud.so` kaynağı hazır |
