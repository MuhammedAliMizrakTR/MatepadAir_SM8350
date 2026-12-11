# 01 — DirtyFrag Legacy: 5.4 Sendpage Vektörü (kaynak-kod analizi)

Bu belge, CVE-2026-43284 (DirtyFrag) primitivinin vanilla **v5.4** çekirdeğinde
nasıl çalıştığını, kaynak kod düzeyinde gösterir. Amaç: "5.4'te ölü" kamuya açık
hükmünü doğrulamak ya da çürütmek ve DBY2-W09 portunun teknik zeminini kurmak.

> Referans kaynak kod: `reference/linux-v5.4/` (torvalds/linux **v5.4** tag'inden
> `udp.c`, `ip_output.c`, `esp4.c`, `skbuff.h`, `skbuff.c`, `module.c`,
> `include/uapi/linux/module.h`). Satır numaraları bu dosyalara aittir.

## 1. DirtyFrag nedir?

Zincir iki CVE'den oluşur:

- **CVE-2026-43284** — xfrm/ESP: "esp: avoid in-place decrypt on shared skb frags".
  Bir ESP paketinin decrypt'i, skb'nin sahip olmadığı sayfalara (örn. bir dosyanın
  sayfa-önbellek sayfaları, `splice` ile pipe'a alınmış) **yerinde** yazabilir.
- **CVE-2026-43500** — RxRPC varyantı (aynı sınıf).

Yazma primitivi: 16 bayt hizalı herhangi bir dosya bloğu, write izni ve
copy-on-write olmadan değiştirilebilir. Bunun için:

1. Bir IPsec SA (ESP, AES-CBC) kurulur (Android'de `IpSecManager` API'si ile —
   uygulama izni gerekmez, API 28+; HOS 4.2 = API 31 ✅).
2. Hedef dosyanın sayfa-önbellek sayfası `splice(file → pipe)` ile pipe'a,
   oradan `splice(pipe → UDP)` ile ESP-in-UDP paketine eklenir (zero-copy).
3. Alıcı tarafta `esp_input` paketi **kopyalamadan** decrypt eder → sayfa
   önbelleğe yazılır.
4. **IV formülü:** CBC'de `P₁ = DEC(C₁) XOR C₀` ve `C₁` = dosyanın mevcut
   16 baytı, `C₀` = IV olduğundan:
   `IV = AES-ECB-DEC(key, mevcut_icerik) XOR istenen_icerik`.
   DFRoot'un `compute_iv()` mantığı birebir budur.

DFRoot zincirinin aşamaları (kamu README'si):
IpSec transform → `splicehelper`'ı `crash_dump64`'e yaz (SELinux `crash_dump`
alanı `vendor_file` okuyabilir) → `dfroot.ko`'yu `vendor_file`'a yaz →
`libc++`'e shellcode hook (init, uid=0) → `vendor_modprobe` alanında `insmod` →
LKM: SELinux permissive + `call_usermodehelper` ile bootstrap → ksud (KernelSU
late-load). Root **ephemeral'dır**: reboot temizler.

## 2. "5.4 ölü" hükmü ve neden eksik

Kamu araştırması (HirokiAkihiko, V4bel issue #23) şunu söylüyor:

> `MSG_SPLICE_PAGES` 6.5'te geldi; 5.4'te `splice()` → UDP düzenli **kopya**
> yapar, paylaşılan sayfa ekleme yok → primitiv yok.

Bu, **6.1–6.4 için doğru** olan bir gözlemle 5.4'ü karıştırıyor olabilir:
6.1'de `udp_sendpage()` `MSG_SPLICE_PAGES` bayrağını set ediyor ama
`__ip_append_data()` bu bayrağı işleyemiyor → kopya yolu ("accidental
mitigation"). Oysa 5.4, `MSG_SPLICE_PAGES` serisinden **önceki** saf sendpage
çağında ve aşağıda görüldüğü gibi zero-copy ekler.

## 3. v5.4 zincirinin kaynak-kod kanıtları

### 3.1 splice → UDP: sayfalar doğrudan skb'ye bağlanır (kopya yok)

`net/ipv4/udp.c:1245` — `udp_sendpage()`:

```c
ret = ip_append_page(sk, &inet->cork.fl.u.ip4, page, offset, size, flags);
```

`net/ipv4/ip_output.c:1319` — `ip_append_page()` içinde (`:1423`):

```c
if (skb_append_pagefrags(skb, page, offset, len)) { ... }
```

`net/core/skbuff.c:3588` — `skb_append_pagefrags()`:

```c
} else if (i < MAX_SKB_FRAGS) {
    get_page(page);                          /* yalnızca referans sayacı */
    skb_fill_page_desc(skb, i, page, offset, size);  /* doğrudan bağ, kopya yok */
}
```

`include/linux/skbuff.h` (v5.4) içinde **`SKBFL_SHARED_FRAG` diye bir bayrak
yok** (grep ile doğrulandı) — yani "paylaşılan frag" işaretleme/defansı daha
icat edilmemiş. Pipe buffer'ları dosyanın sayfa-önbellek sayfalarına
referans verdiği için (`page_cache_pipe_buf_ops`), ESP decrypt'i bu sayfalara
yazar.

### 3.2 esp_input: `!skb_cloned` fast path → yerinde decrypt

`net/ipv4/esp4.c:696` — `esp_input()` (`:726`):

```c
if (!skb_cloned(skb)) {
    if (!skb_is_nonlinear(skb)) { nfrags = 1; goto skip_cow; }
    else if (!skb_has_frag_list(skb)) { nfrags = nr_frags + 1; goto skip_cow; }
}
err = skb_cow_data(skb, 0, &trailer);   /* yalnızca clone ise */
...
skip_cow:
    ...
    err = skb_to_sgvec(skb, sg, 0, skb->len);  /* sg = skb'nin kendi sayfaları */
    /* aead decrypt: sg → sg, yerinde yazım */
```

Döngü/döngü-dışı (loopback) teslimatta skb clone edilmediği sürece
`skb_cow_data` **çağrılmaz** → decrypt, pipe sayfalarının (dosyanın sayfa
önbelleği) üzerine yazılır. Primitiv tam olarak budur.

### 3.3 Cipher-only ESP: `authenc(digest_null, cbc(aes))`

`esp4.c:861` — `esp_init_authenc()`: aalg yoksa `x->aalg->alg_name` yerine
`"digest_null"` kullanır:

```c
snprintf(authenc_name, ..., "%s%sauthenc(%s,%s)%s",
         x->geniv ?: "", x->geniv ? "(" : "",
         x->aalg ? x->aalg->alg_name : "digest_null",
         x->ealg->alg_name, ...);
```

Yani **ICV'siz (cipher-only) ESP** vanilla 5.4'te desteklenir — Android
`IpSecTransform.setEncryption(CRYPT_AES_CBC)` ile DFRoot'un kullandığı yol
birebudur. `digest_null` + `authenc` + `echainiv` + `cbc(aes)` config
gereksinimleri P0 provasında `CONFIG_CRYPTO_*` üzerinden doğrulanacak.

### 3.4 Paket düzeni (P1 kanaryası için spesifikasyon)

DFRoot `exp.c` 40 baytlık bir UDP payload'ı üretir (`vmsplice` 24 B + `splice`
16 B). Düzen:

```
[esph 8B][IV 16B][dosyanın mevcut 16 baytı = C₁]
 \______ 24 B "hediye" (kullanıcı belleğinden) ____/
```

- `skb_to_sgvec` ESP başlangıcından itibaren okur; ciphertext `offset 24`'ten
  başlar (`esph 8 + IV 16`). **Not (p1canary selftest düzeltmesi):** bu offset
  16'ya bölümense de gerekmez — `esp_input` önce esph+IV'yi lineer bölgeye
  çeker, crypto walk rastgele sg offset'lerini işler; asıl şart cipher
  **uzunluğunun** blok boyunun (16) katı olmasıdır.
- Dosya bloğu **ilk ciphertext bloğudur** (`C₁`), `C₀ = IV`:
  `IV = AES-ECB-DEC(key, mevcut) XOR istenen` → decrypt yazımı hedef dosya
  sayfasına gider.
- `esp_input` `pskb_may_pull(esph+iv=24)` yapar; lineer kısım esph+IV,
  dosya frag'i `offset 24`'te ✅.

### 3.5 SA kurulumu — CAP_NET_ADMIN gerekmez

DFRoot Java tarafı (`ExploitRunner.java`) `IpSecManager.openUdpEncapsulationSocket()`
+ `allocateSecurityParameterIndex()` + `IpSecTransform.Builder` kullanır; SA'ları
sistem hizmeti (`android.net.IpSecService`) kurar. Uygulama kendisi netlink
yollamaz → **user namespace / CAP_NET_ADMIN gerekmez**. HOS 4.2'de framework
AOSP tabanlı olduğundan API mevcut; P0 `service check ipsec` ile doğrular.

## 4. LKM yükleme kapısı (v5.4 `kernel/module.c` kanıtları)

Portun ikinci büyük sorunu: `dfroot.ko`'nun Huawei `5.4.86-qgki` üzerinde
yüklenebilmesi. v5.4 kodu üç kapı gösteriyor:

1. **Vermagic (`check_modinfo`, `module.c:3102`):**
   `same_magic(modmagic, vermagic, info->index.vers)` — `has_crcs` (module'da
   `__versions` bölümü varsa) doğru olduğunda **ilk boşluğa kadar olan kernel
   sürüm kısmını atlar** (`:1359-1368`), yalnızca suffix'i karşılaştırır:
   `SMP preempt mod_unload modversions aarch64`. Yani suffix'i eşleştirerseniz
   `5.4.86-qgki-g8be10807c8fe-dirty` kısmının birebir aynı olmasına gerek yok.
2. **`module_layout` CRC (`check_modstruct_version`, `:3808` → `check_version :1300`):**
   - `__versions` **yoksa** → `try_to_force_load` → `CONFIG_MODULE_FORCE_LOAD`
     yoksa `-ENOEXEC`.
   - `__versions` **var ama `module_layout` girdisi yoksa** →
     `pr_warn_once("no symbol version for ...")` → **`return 1` (geçirir)**
     (`:1333-1336`, "Broken toolchain. Warn once, then let it go.").
   - Aynı şekilde sembol bazlı CRC eşleşmezse değil, **girdi hiç yoksa**
     geçirir; eşleşmeyen CRC varsa reddeder (`:1325-1330`).
3. **`MODULE_INIT_IGNORE_VERMAGIC` (uapi `module.h:6-7`)** yalnızca
   `CONFIG_MODULE_FORCE_LOAD` varsa işe yarar; ana strateji bu değil.

**Port stratejisi (P2):** Vendor `/vendor/lib/modules/*.ko` dosyalarından
gerçek vermagic string'i + `module_layout` CRC'si + ortak sembol CRC'leri
`strings`/ELF parse ile çıkarılır; kendi .ko `__versions` bölümü ya
vendor CRC'leriyle doldurulur ya da girdileri silinip bölüm korunur
(boyut ≠ 0 → `has_crcs` true kalır, eksik girdiler "let it go" ile geçer).
Ayrıca 5.4'te `kallsyms_lookup_name` hâlâ **export'ludur** (5.7'de kaldırıldı) —
DFRoot'un kprobe hilesi yerine direkt çağrı mümkün; kprobe yoksa bile
çalışır. `CONFIG_KPROBES` P0'da kontrol edilir.

## 5. Kalan belirsizlikler (P0/P1 kapatır)

| # | Soru | Nasıl cevaplanır |
|---|------|------------------|
| 1 | Huawei SPL bu CVE'yi geri taşıdı mı? (mainline yama 2026-05; HOS 4.2 güncellemeleri 2024-25'te bitti → taşıma olasılığı çok düşük) | P0: SPL tarihi + P1 kanaryası (kanarya = kesin cevap) |
| 2 | `CONFIG_INET_ESP` var mı, `esp4` modül mü gömülü mü? | P0: config + `/sys/module/esp4` + dfcanary `xfrm` modu (NEWSA) |
| 3 | `algif_aead`/`authencesn` (CopyFall prereq) açık mı? | P0: `/sys/module/algif_aead`, dfcanary AF_ALG bind |
| 4 | Unprivileged userns açık mı? (RxRPC/CopyFail yolları için) | P0: dfcanary `unshare` testi |
| 5 | `MODULE_SIG_FORCE` açık mı? (imzasız .ko reddi) | P0: config + `/sys/module/module/parameters/sig_enforce` |
| 6 | Huawei'nin kendi korumaları (RKP/DEFEX benzeri) var mı? | P0: config (CFI/PAC) + dmesg; P2'de kprobe/insn-patch yolu test edilir |
| 7 | `crash_dump64` ve hook hedefi kütüphanesi HOS'ta mevcut mu? | P0: dosya yolları + DFRoot `detect_ko_target` mantığının HOS'a uyarlanması |
