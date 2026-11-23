# AnkaRe /4 canlı kabulü — doğrulanan Gemma profili

**BLOCKED.** Tek yeni izole RUN `9e2bbcdb1b9c47b5855e0842e1e5e06f` Planner'ı ve altı gerçek Ghidra gözlemini tamamladı. Analyst yanıtı `missing_required_causal_refs` ile reddedildi. Zorunlu üst düzey atıflar `[11,17,23,29,35,41,6]` idi. Yanıt altı Ghidra kaydına atıf yaptı ve Planner'ın nedensel handoff kaydı `#6`yı atladı. Ret kanıtı `#49`, Analyst karar receipt'i `#50`. Yanıt provider'da `finish_reason=stop` ile bitti. Uygulama ve SQLite durumu `paused`.

RUN öncesi tek salt okunur `GET /api/v1/models`, önceki immutable profille birebir eşleşti. Model ve instance `gemma4-12b`, quantization `Q4_K_M`, loaded context 47.360, client context 16.384 ve output 1.024. Runtime config, transport ve capability hash'i aynı. İki çağrının standart hazırlık GET'leri de geçti. `temperature=0`, `reasoning_effort=none` ve strict JSON schema korundu.

| Faz | Exact bayt | Predictive bayt | Sağlayıcı token girdi / çıktı | Karar |
|---|---:|---:|---:|---|
| Planner | 4.809 | 14.186 | 884 / 407 | Kabul edildi |
| Analyst | 8.416 | 14.179 | 1.953 / 580 | Exact geçti, atıf nedeniyle karar reddedildi |
| Analyst Review | — | 14.229 | — | Ulaşılmadı |
| Critic | — | 14.729 | — | Ulaşılmadı |

Provider toplamı **3.824 token** ve bildirilen reasoning 0. Bütçe defteri **2 çağrı, 69.632 token, 10 attempt ve 1.800.000 active_ms** ayırdı. Bunlar rezervasyon değerleridir. Dört predictive kontrol 14.848 bayt sınırından geçti. 512 bayt safety ve 16 direct citation sınırı korundu.

Altı Ghidra dispatch'i `normalize_units`, `base_charge`, `discount_charge`, `delivery_charge`, `loop_charge` ve `quote_total` için tamamlandı. Gözlem kimlikleri `[11,17,23,29,35,41]`, receipt kimlikleri `[13,19,25,31,37,43]`. Manifest bu bağlantıları ve hash'leri içerir. Native süreç temizliği doğrulandı.

Reddedilen model yanıtı `quote_total(-2)=42`, `quote_total(6)=54` ve `quote_total(12)=102` iddialarını içeriyor. Karar kabul edilmediği için **0 objdump decode, 0 bağımsız evaluation ve 0 claim verdict** gerçekleşti. Sayılar bağımsız olarak doğrulanmadı. Ham Critic assessment, finite coverage, adjudication ve final oluşmadı. `goal_verified=false`. Completed offline replay **0**.

- Case SHA256 `c7784d0969762bfc8a8e0a035df771c6236e757ef6aac3cf7728d0ee4e840d55`
- Source pin SHA256 `a5062c24091afe1d2bcb27e9e00879c38dc7f51dfc2337f264fd0abc75e1f640`
- Yeni source snapshot SHA256 `6af551164bb31d4257a3818384f76efdd547f2fb2a13f9385c588b1bacc92621`
- Sertifika `/2` SHA256 `c94e0c0be0780da9e511ae437970d0d9dd1dbd24e7fa19cd58bab5f47933a46c`
- RUN config SHA256 `f33532bcf493d61f13760cf8bde42249d92225bf08cdcc2166110eb56b7206eb`
- Yeni SQLite SHA256 `4f91e3be72e70126c68fce9f1ea9e15202cd3c7e745f8d90e8784d0aa30d59e5`
- Önceki BLOCKED RUN SQLite SHA256 `3136da24bcaa9e66cc4048934cc23f36a2a3b5c3dcd2c6c1bacd1c614d003fe8`

Önceki modelsiz kabulün kaynak pin'i ve 1.536 tarihsel artefakt doğrulandı. Önceki BLOCKED RUN `78d890392d024617818a4050eaaf953d` korunarak yeni RUN ayrı SQLite dosyasında tutuldu. Hedef ELF çalıştırılmadı. Cloud, repair, retry, fallback, ikinci RUN, commit veya push yapılmadı.

[Kanıt manifesti](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-context-live-confirmed-20261121/evidence-manifest.json)
