# AnkaRe /4 Analyst handoff prompt revizyonu

`interprocedural-decisions/4.1` yalnız /4 opt-in Analyst rolünün görev talimatına şu cümleyi ekler.

> Include every required ID in top-level evidence_refs, including the handoff.

Planner, Analyst Review, Critic ve ortak system metni birebir aynı kalır. Tarihsel yanıttaki altı Ghidra atfı, Planner’ın zorunlu `#6` handoff atfını karşılamaz. `#6` üst düzey nedensel referanstır. Sayısal claim'ler için mevcut analitik kaynak kuralı uygulanır. Atıflar eklenmez veya yeniden yazılmaz. Tekrar eden bir ID, tüm zorunlu ID'ler mevcutsa 16 öğe sınırı içinde kabul edilir.

## Kaynak ve kimlik

| Dosya | Değişiklik |
| --- | --- |
| `app/rea_multistage.py` | İki prompt revizyonunu ayırır, /4.1 için ortak system metnini ve etkin rol talimatlarını birlikte hash'ler. |
| `app/rea_context.py` | Sertifika hesabı, exact admission ve frozen girdi doğrulaması case/config'deki prompt kimliğini kullanır. |
| `tests/multistage_live.py` | Gelecekte hazırlanacak yeni /4 case'leri açıkça /4.1'e sabitler. |
| `tests/test_multistage.py`, `tests/test_context_capacity.py` | /4 ve /4.1 pin ayrımını, frozen isteği ve mevcut nedensel atıf kurallarını sınar. |

`context-policy/3`, `interprocedural-handoff/4`, kapasite sertifikası `/2`, 512 bayt safety ve 16 öğe sınırı sürer. Önceki /4 revizyonu aynı system hash'ine ve eski rol talimatlarına bağlıdır. Arşivdeki kaynakla tarihsel sertifika ve Analyst talimatı yeniden üretildi. Yeni çalışma ağacıyla eski kod pin'i farklıdır ve mevcut RunCoordinator bu farkı reddeder. Tarihsel bir RUN için yeni prompt uygulanmadı.

| SHA256 | Değer |
| --- | --- |
| Prompt /4.1 | `dde848b383a972d461f69a7a12ea0ae84aa3a5f146b89e4faaa5d335e4933866` |
| Case | `3cb1638524114c2da87fa5bae3e888a47bf23e3e726c176881658fc0de96fdac` |
| Source pin | `c704c23d56a0fd2006e8e7f5450d9dc10aa5fbacf69e443e5ed2fd705e7f0050` |
| Source snapshot | `697985ea4fdd7899d6a640776a2546a79702d7de3601eea14e034c03a3d0bdcc` |
| Code identity | `914bf0e02f5983bf85855537b6efd05204b6cc862efa635e91794836a1f2af5d` |
| Offline config projeksiyonu | `eb44b91a52cb8062dd76485c1ba00a13d1a80947c3749a6dd7722656b4a61aea` |
| Implementation | `247e0006263ce1a7423130897e38239da29eb2209a770f676a6d5b475193a41f` |
| Sertifika /2 | `49a4d8671bbfedc9f5fa1049d5c997a07d4454f7ac638938ab3d2ea247d93c9b` |

Config hash'i revize case, prompt ve code identity ile arşivdeki registry/authority kimliklerinin offline bileşimidir.

## Kapasite

Exact değerler aynı onaylı ELF case'inin arşivlenmiş kanıtlarının salt okunur /4.1 projeksiyonundan ölçüldü. Dört fazlı, scripted provider'lı test ayrıca normal frozen istek üretimini ve exact admission'ı çalıştırdı.

| Faz | Exact bayt | Predictive bayt | Limit | Predictive boşluk |
| --- | ---: | ---: | ---: | ---: |
| Planner | 4.809 | 14.186 | 14.848 | 662 |
| Analyst | 8.493 | 14.256 | 14.848 | 592 |
| Analyst Review | 10.091 | 14.229 | 14.848 | 619 |
| Critic | 10.542 | 14.729 | 14.848 | 119 |

Analyst'in hem exact hem predictive maliyeti 77 bayt arttı. Diğer üç fazın değerleri birebir aynı.

## Atıf ve kurtarma

- Tarihsel ham Analyst cevabı yine `missing_required_causal_refs` ile reddedildi. Yedi zorunlu ID ile sentetik karar geçti. İkinci `#6` ve 16 öğe kabul edildi, 17 öğe reddedildi.
- Eksik `#6` için başka bir ID'nin tekrarlanması veya yalnız claim içinden handoff atfı yetersiz kaldı. Handoff'un claim için analitik kaynak olarak kullanımı ve schema dışı ID reddedildi. Review ve Critic'in zorunlu handoff kontrolleri ve yabancı provenance reddi geçti.
- Frozen istek yeni Analyst talimatını ve pin'ini taşıdı. Eski pin eski metni kullandı. Birbiriyle uyuşmayan case/config pin'leri provider ve araç işlemlerinden önce reddedildi.
- Scripted SIGKILL senaryoları negatif admission'ı ve uçuş hâlindeki unknown isteğin yeniden gönderilmemesini doğruladı. İki ayrı süreçte completed replay sonucu, inference kayıtları, rezervasyon ve SQLite kanıt/attempt/checkpoint/import snapshot'ları aynı kaldı.
- Hedefli suite **33 geçti**. Üç SHA256 sabitli kaynaktan uygun flag'lerle derlenen izole fixture'larda 96 bounded `objdump` çağrısı kaydedildi.

## Tarihsel bütünlük

1.616 arşiv dosyasının hash'i eşleşti. Sayı, önceki 745 tarihsel dosyayı ve iki BLOCKED koşunun manifestindeki artefaktları içerir.

| RUN | SQLite durumu | SQLite SHA256 |
| --- | --- | --- |
| `78d890392d024617818a4050eaaf953d` | `approval_required` | `3136da24bcaa9e66cc4048934cc23f36a2a3b5c3dcd2c6c1bacd1c614d003fe8` |
| `9e2bbcdb1b9c47b5855e0842e1e5e06f` | `paused` | `4f91e3be72e70126c68fce9f1ea9e15202cd3c7e745f8d90e8784d0aa30d59e5` |

Çalışma sırasında canlı inference, gerçek Ghidra, ELF yürütme veya tarihsel RUN resume yapılmadı. Modelin yeni talimatı gerçek bir çağrıda takip edip etmediği henüz ölçülmedi.

## Tam regresyon

**Offline kabul tamamlandı.** 96 pakette **1584 geçti, 2 skip, 0 failure ve 0 error**. Önceki taban 1580 geçti ve 2 skip idi. `context_capacity` paketine 4 test eklendi. Skip'ler mevcut opt-in Codex testleridir.

Tam regresyonda yalnız doğrulanmış ve izole ELF fixture'larında **667 bounded objdump çağrısı**, 22 benzersiz decoder/ELF/adres anahtarı kaydedildi. Hedefli suite sayımları ayrıdır. Tüm çağrılar önceden doğrulanan compiler receipt, ELF SHA256 ve adres aralığıyla eşleşti. Canlı workflow dispatch sayısı sıfırdır.

[Kanıt manifesti](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-analyst-handoff-20261121/evidence-manifest.json)
