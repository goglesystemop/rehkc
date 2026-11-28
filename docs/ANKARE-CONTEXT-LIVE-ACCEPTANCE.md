# AnkaRe /4 canlı kabul sonucu

**BLOCKED.** Tek izole RUN `78d890392d024617818a4050eaaf953d`, Planner model hazırlık kontrolünde durdu. Uygulama yüklü model kataloğunda `gemma4-12b` için sabit `Q4_K_M` profilini ve runtime/capability konfigürasyonunu birebir eşleştiremedi. Uygulamanın gerekçesi `Loaded model runtime/config/capability changed; no auto-load`. Katalog cevabının gövdesi saklanmadığından hangi alanın ayrıştığı veya beklenen instance'ın listede olup olmadığı doğrulanamadı.

Normal hazırlık yolu tek `GET /api/v1/models` gönderdi. LM Studio debug logu GET'i doğruladı. Inference POST, sağlayıcı yanıtı ve sağlayıcı token kullanımı oluşmadı. Bütçe defteri Planner için **1 çağrı, 34.816 token, 2 task attempt ve 1.800.000 active_ms** ayırmıştı. Bunlar rezervasyon değerleridir. Model hazırlığı POST'tan önce durdu. İç `issued-initial-1` checkpoint'i #3'e bağlı kaldı ve iki operasyon `unknown` durumunda korundu. RUN operatör görünümünde `paused`, SQLite'ta `approval_required`. Durum ve rezervasyon kayıtları yeniden sınıflandırılmadı.

| Faz | Predictive | Gerçek exact | Sonuç |
|---|---:|---:|---|
| Planner | 14.186 | 4.809 | Exact geçti. Model hazırlığı BLOCKED. |
| Analysis | 14.179 | — | Ulaşılmadı. |
| Analyst Review | 14.229 | — | Ulaşılmadı. |
| Critic | 14.729 | — | Ulaşılmadı. |

Dört predictive hesap aynı immutable case'e ait ve 14.848 bayt giriş sınırını geçmiyor. 512 bayt güvenlik payı korundu. Planner'ın actual exact girdi manifesti, kaynak kapanışı ve SQLite bütünlüğü yeniden hesaplanarak doğrulandı.

Ghidra dispatch **0**, benzersiz objdump decode **0**, bağımsız değerlendirme **0**. Model iddiası, refuted verdict, bağımsız gözlem, ham Critic assessment, finite coverage veya kalıcı adjudication oluşmadı. `goal_verified=false` ve `workflow_completed=false` olarak raporlandı. Başarılı workflow için beklenen `partial` final durumuna ulaşılmadı. SQLite'ta final/adjudication yok ve completed replay sayısı **0**. Tek yeni RUN dışında başka RUN, retry, model ayarı değişikliği veya model sorgusu yapılmadı.

- Case SHA256 `c7784d0969762bfc8a8e0a035df771c6236e757ef6aac3cf7728d0ee4e840d55`
- Source pin SHA256 `a5062c24091afe1d2bcb27e9e00879c38dc7f51dfc2337f264fd0abc75e1f640`
- Source snapshot dosya SHA256 `142f949963d33c260b4f9989db814b45bfc00928d10e452630c2965a272df8f9`
- Sertifika SHA256 `c94e0c0be0780da9e511ae437970d0d9dd1dbd24e7fa19cd58bab5f47933a46c`
- RUN config SHA256 `ed5d1c20f4376b7522c9713faa14b121580383e8645dbc68633183a53b241897`
- Planner manifest SHA256 `b73c35929fbb5a5b908bda38e541b186b4614ec3b100cce2312d97e4199268ef`
- Yeni SQLite dosya SHA256 `3136da24bcaa9e66cc4048934cc23f36a2a3b5c3dcd2c6c1bacd1c614d003fe8`

Önceki 96 paketlik modelsiz kabulün 1.580 pass, 2 skip, 0 fail ve 0 error sonucu doğrulandı. Son kaynak aynı kaldı. Önceki 1.516 artefakt SHA256 ile karşılaştırıldı. Tarihsel RUN'lar yazma veya resume işlemi görmedi. Commit/push yok.

[Kanıt manifesti](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-context-live-20261121/evidence-manifest.json) · [Tek koşunun çıktısı](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-context-live-20261121/live/first.json) · [Önceki modelsiz kabul raporu](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/rehkc/docs/ANKARE-MARKER-REGRESSION-ACCEPTANCE.md)
