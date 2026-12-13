# Root-My-Huawei-Legacy — Huawei port checklist

Kaynak: `xorpix/Root-My-Galaxy-Ultra` (Apache-2.0; upstream Root My Galaxy
Next / @rushiranpise). İstenen HER özellik tek tek izlenir.
Durum: ☐ bekliyor · ☑ tamam · ⚠ kısmi

## Marka & kimlik
| # | İstek | Durum |
|---|---|---|
| 1 | Uygulama adı **Root-My-Huawei-Legacy** | ☑ `app_name` (EN+TR) |
| 2 | Paket **`com.neo.root.huawei.legacy`** | ☑ applicationId + tüm izin/authority/queries/shortcut/provenance; d2helper → `…legacy.d2helper`; `D2Protocol.CONTROLLER` |
| 3 | Info + GitHub → bizim repo, yapımcı **Mualiy (MuhammedAliTR)** | ☑ README (yazıldı, Mualiy kredilerde + başlıkta) |
| 4 | Sürüm **1.0 Stable initial Release** | ☑ `1.0.0` · ☑ release workflow (`huawei-release.yml`) + `v1.0` etiketi |
| 5 | **min Android 9 (28)**, **hedef Android 17 (37)**, API 31 uyumu | ☑ minSdk 28 / targetSdk 37 / compileSdk 37 · ⚠ 28–31 denetimi CI ile |

## Kaldırılacaklar
| # | İstek | Durum |
|---|---|---|
| 6 | **OdinHelper / Odin erişimi** gitsin | ⚠ Odin markası tamamen silindi (d2_title → "Açılış yardımcısı"/"Boot helper"; tüm early_root Odin cümleleri). **`d2helper` modülü KORUNDU** — "İlk kilit açmadan önce root" (en önemli özellik) bu yardımcısız çalışmıyor. Saf silme = erken-root'un ölümü. |
| 7 | **Açılışta root gecikmesi** kaldırılsın | ☑ MainActivity SettingsCard satırı çıkarıldı |
| 8 | Samsung yeniden başlatma hedefleri (Odin/Download/EDL) | ☐ `RebootTargets.kt` |

## Korunacaklar
| # | İstek | Durum |
|---|---|---|
| 9 | **Shizuku yöntemi** | ☑ dokunulmadı |
| 10 | **Kablosuz ADB** | ☑ dokunulmadı |
| 11 | **Çalışma yönetimi (foto 2) tamamen** | ☑ hiçbir özellik kaldırılmadı |
| 12 | **Foto 4**: Açılışta root · **İlk kilit açmadan önce root (en önemli)** · Otomatik yazılımsal yeniden başlatma | ☑ korundu |
| 13 | **Foto 5**: Zygote · Yazılımsal reboot · Root olmadan reboot · **Pil kullanımı + Artık dosyalar** | ☑ ikisi de mevcut |

## Eklenecekler
| # | İstek | Durum |
|---|---|---|
| 14 | **Yük yönetimi**: Huawei KO payload + dfroot payload, **uygulama içi (offline)** | ☑ iskelet: `df/catalog.json` += 5 `df-dby2w09-*` girdisi (buildState pending-p2) + `ko/README-DBY2.md` (dfroot.ko dahil); gerçek .ko = P2 |
| 15 | Her KSU çeşidi için `df-DBY2W09-<flavor>.ko` | ☑ adlar + katalog bağlandı (5/5); içerik P2 bekliyor (exp.c seçici TODO) |
| 16 | **SusFS 2.3.0 desteği** | ☑ **v2.3.0** modül string'lerinde doğrulandı (`susfs supercall … version v2.3.0`, `v2.3.0-gki`); bundle+loader+status+priority .so + GPL kaynak arşivi `backends/susfs/` yerinde; canlı API doğrulaması cihazda (P3) |

## İkon (kullanıcı tarifi, tamamlandı)
☑ Beyaz arkaplan (`launcher_background=#FFFFFF`) + arkada **Huawei kırmızı**
çiceği (#CF0A2C, 8 petal) + önünde **RGMU yeşil yaprağı** (#78966F, upstream
yol verisi korunuyor, kucultulup alta kaydırildi) — ikisi de gorunur,
hicbiri digerini engellemez. `ic_launcher_foreground.xml` (adaptive) +
`mipmap-anydpi/ic_launcher.xml` (legacy <26) + `values/colors.xml`.

## Yayın
| # | İstek | Durum |
|---|---|---|
| 17 | GitHub **"1.0 Stable initial Release"** + APK | ☑ repo kökü workflow (`huawei-app.yml` + `huawei-release.yml`); `v1.0` etiketi + release bu turda |

---
Not: Kotlin `namespace = "dev.busung.s25uroot"` bilinçli korunuyor (upstream
notu: taşımak bütün ağacı dokunmak). Kullanıcıya görünen kimlik =
`com.neo.root.huawei.legacy` ✓
