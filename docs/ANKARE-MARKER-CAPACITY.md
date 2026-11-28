# AnkaRe — Marker kapasite üst sınırı

Critic predictive üst sınırı 14.890 bayttan **14.729 bayta** indi. Giriş sınırı **14.848 bayt** ve kalan pay **119 bayt**. Gerçek case'in dört aşaması için exact ve predictive ölçümler geçti. Kabul durumu **BLOCKED**.

## Hesap ve çalışma anı denetimi

`rea.capacity-certificate/2` yalnız açıkça seçilen `/4` opt-in case için geçerli. Eski case'lerde `/1` hesabı ve tarihsel kayıtlar korunur. Yeni case sertifika sürümünü immutable konfigürasyonuna dahil eder. Girdi manifesti sertifikayı içerir. Replay aynı case ve implementation ile sertifikayı yeniden doğrular.

`task-contract` checkpoint'i her aşamada tek `operator/task_contract` kaynağını belirler. `multistage-request` checkpoint'i Planner'ın tek `operator/analysis_request` kaynağını belirler. Sonraki fazlar o seed kaydını model girdisine koymaz. Kaynak denetimi ID, aktör, ebeveyn listesi ve beklenen tam payload hash'ini karşılaştırır. Seçili marker fazlalığı, sahte kaynak veya serileştirilmiş kart taşması model rezervasyonundan önce kalıcı yerel ret üretir. Yerelde bulunan seçilmemiş satırlar korunur.

`capacity_project()` sözleşme marker'ından yalnız sabit `document_ref`, istek marker'ından yalnız boolean `source_and_oracle_withheld` alanını taşır. Model kartının diğer alanları `id`, sabit `kind` ve `truncated=false` değeridir. Dört haneli ID ve boolean'ın daha uzun `false` gösterimi ile `cost()` farkları **119 + 120 = 239 bayt**. İki kartın birlikte artışı 240 bayttır. Boş evidence dizisinin köşeli parantezleri temel maliyete dahil, aradaki virgül ise 23 kart için ayrılan 22 ayraç üst sınırına dahil. Unicode ve escaping aynı iç ve dış JSON serileştirmesinden geçer. Model şeması, 16 citation, marker dışı görünür kanıt, Ghidra/audit boyut zarfları, 512 bayt güvenlik payı ve bütçeler korunur.

| Faz | Tarihsel exact | Predictive | Giriş sınırı |
|---|---:|---:|---:|
| planner | 4.809 | 14.186 | 14.848 |
| analyst | 8.416 | 14.179 | 14.848 |
| analyst-review | 10.091 | 14.229 | 14.848 |
| critic | 10.542 | 14.729 | 14.848 |

Exact değerler `fd265dc87c6f482d8e1a6b2162c1eea5` kayıtlarının salt okunur izdüşümü. Critic #63/#65/#67 gözlemleri ve #69/#71/#73 refuted kayıtları aynı görünür sette kaldı. Ölçümde eski kayıtlar yeniden yürütülmedi.

## Regresyon ve kanıtlar

Dar paket 29/29. Kapsam marker sayısı/kaynağı ve aşımı, ID basamak geçişi, Unicode ve escaping, bir bayt altı/eşit/üstü, negatif admission, SIGKILL, unknown recovery, provenance hash ve iki ayrı süreçte tamamlanmış scripted replay. Replay testi yeni model/native çağrı, token rezervasyonu veya yinelenen evidence oluşmadığını denetler.

Son sabit kaynaklarla 96 paket baştan çalıştı. Toplam 1582 test, 1573 geçti, 2 atlandı, 6 fail, 1 error. Engellenen paketler claim_validation (4 fail, 1 error); quality_routing (1 fail, 0 error); role_models (1 fail, 0 error). Uyumlu kayıt bulunamayan çağrılar için test sürücüsü hata üretti. Bu koşu temiz tam regresyon olarak kabul edilmedi.

Quality routing'deki tek hata ilk offline sürücünün fixture SHA256'sını tek seferde okumasından kaynaklandı. Uygulama kaynağına dokunulmadan bu okuma parçalı hâle getirildi ve paket ayrı doğrulamada 42/42 geçti. Ham tam regresyon sayıları aynen kaydedildi.

Test sürücüsü yalnız decoder SHA256, hedef SHA256 ve adres aralığı birebir eşleşen tarihsel çıktıları kullandı. Bu sonuçlar fixture coordinator/SQLite ve offline parser değerlendirmesidir. Gerçek inference, Ghidra ve objdump başlatılmadı. Yeni canlı RUN, commit veya push yok.

- Case SHA256 `c7784d0969762bfc8a8e0a035df771c6236e757ef6aac3cf7728d0ee4e840d55`
- Source pin SHA256 `a5062c24091afe1d2bcb27e9e00879c38dc7f51dfc2337f264fd0abc75e1f640`
- Sertifika SHA256 `c94e0c0be0780da9e511ae437970d0d9dd1dbd24e7fa19cd58bab5f47933a46c` (canonical)
- Implementation SHA256 `44f09246332cccbba39b3a98384891cb687e0ff9919b8e5d88d0947ecb40c95b`
- Önceki 745 artefaktın SHA256 karşılaştırması geçti.

- `app/rea_context.py`
- `app/rea_multistage.py`
- `tests/multistage_live.py`
- `tests/test_context_capacity.py`
- `tests/test_multistage.py`

[Kanıt manifesti](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-marker-bound-20261120/evidence-manifest.json) · [Faz ölçümleri](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-marker-bound-20261120/measurements.json) · [Tam regresyon özeti](/home/poyrazhkc/Documents/Codex/2026-10-26/kanka-imdi-bizim-githubda-rehkc-adl/work/ankare-marker-bound-20261120/regression-extended/summary.json)
