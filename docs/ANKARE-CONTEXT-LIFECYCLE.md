# AnkaRe — Dinamik context lifecycle aday filtresi

2026-11-20; feat/local-orchestration-core, HEAD 4a328ed. Commit/push yok.
Önceki rapor: ANKARE-DYNAMIC-CONTEXT-LIVE.md.
Kanıt kökü: work/ankare-context-filter-20261120/.

## Uygulama

Yalnız opt-in context seçicisi değişti. Yeni varsayılan explicit policy
rea.context-policy/2, relevance-lifecycle-v2; manifest rea.context-manifest/2.
Eski /1 policy ve manifest okuma/üretme dalı korunur; eski frozen input yeni
filtreyle yeniden sıralanmaz. Code/config pin gevşetilmedi; bu, kod sürümleri
arasında otomatik run migration değildir. Normal legacy context, Responses,
GUI, role factory, /1-/2 inference receipts ve /3 güvence yolları açılmadı/değişmedi.

Lifecycle adları yalnız aday sınıflandırmasıdır. plan/task_completed/run_finished
ve benzeri nötr kayıtlar için mevcut skor, zorunlu ref, typed görev ilişkisi,
olumsuz durum ve causal bağlantılar incelenir. Required referans ve closure,
analitik içerik veya negative/unknown durum varsa kayıt korunur.

Mevcut parent ilişkileri ve evidence_ref/evidence_refs/source_decision/receipt,
proof_refs/tool_refs ile yerel task/task_id→receipt bağları değerlendirilir.
Grafik bağlantısı iki yönde korunur: önemli gözlemin lifecycle atası da, receipt'e
referans taşıyan lifecycle çocuğu da kaybolmaz. Başarısızlık türleri task_failed /
run_aborted nötr filtre adayı değildir. False ok/decision_accepted, isError,
sıfırdan farklı exit_code ve unknown/unresolved/refuted gibi durumlar korunur.
Yeni /2 dalında eski genel EXCLUDED türlerinden negatif terminal taşıyanlar da
aday olabilmektedir; bu başarı/verified etiketi üretmez.

Bağsız ve anlamsal puanı olmayan nötr lifecycle kaydı normal prompt havuzundan
çıkarılır. Manifest candidate_filter.records içinde ID, tür, tam kaynak SHA256,
kept ve gerekçe saklanır. Bu audit modele verilen evidence değildir ve prompt
bütçesine eklenmez; yerel checkpoint'tedir. Filtre aday-retention kararıdır;
sonraki byte/adet bütçesi ayrıca uygulanır.

Working_state hâlâ bütün bounded evidence ile mevcut TaskStore/receipt kayıtlarını
okur. Tamamlanma ve ilerleme prompt adayından bağımsızdır; yeni bağımsız kanıt
sayılmaz. Hiçbir evidence satırı, parent, receipt veya görev geçmişi silinmez.

## Önce/sonra — aynı SQLite kanıt kümesi, modelsiz

Son kaynakla karşılaştırma: final-comparison/; RUN
ab7ce2bd0dd441aeb2b53a7cc69c4816.
Bu, yeni karar/inference çalıştırma değil, aynı snapshot üzerinde iki algoritmanın
salt görünüm karşılaştırmasıdır. Immutable run belgesi değiştirilmedi; iki görünüm
ayrı JSON dosyalarına yazıldı. Eski gerçek canlı RUN'a yazma veya yeniden inference yok.

| Ölçüm | /1 önce | /2 sonra |
| --- | --- | --- |
| Seçim sırası | [1,3,5,4,8,7,6,2] | [1,3,5,4,2] |
| Serialized context + şema | 7244 byte | 6794 byte |
| Normal prompt kaydı | 8 | 5 |
| Store'daki kayıt | 8 | 8 |

**450 byte (%6,21)** çıkarıldı. Bu, kesin provider token tasarrufu değildir;
gerçek inference yapılmadı. Citation enum'unun daralması da serialized boyuta dahildir.

- #1 TaskContract, #2 header: korundu.
- #3 eski Ghidra gözlemi fixture'ı, #4 başarısız yöntem, #5 çelişkili validation:
  tamamı ve kaynak projeksiyonları korundu.
- #6 plan, #7 task_completed, #8 run_finished: zorunlu ref/dependency/receipt veya
  ilgili analitik içerik bağı olmayan completed metadata; gerekçe
  unlinked_operational_lifecycle. Store'da kalırlar.

Önce manifest hash: 9302631266522095347f108101013a77101290ee7b83cebb65bd5020d8285a74.
Sonra manifest hash: 1ea01cd90187ec8246d913bfa737961cd5b89eb2b7ee7ce8bcdbce103b56af86.
Tam iki manifest final-comparison/before-manifest.json ve after-manifest.json'dadır.
Hash'lerin farklı olması sürümlü yeni seçimin beklenen sonucudur; aynı kararın
replay'inde yeniden seçim yapılması anlamına gelmez.

Bu örnekte Ghidra/validation verileri **scripted fixture**'dır; gerçek SQLite,
seçici ve serializer kullanıldı. Önceki gerçek Gemma/Ghidra kayıtları aynen korunur.
Onların daha eski kaydı geri çağırdığına dair yeni bir canlı başarı iddiası yoktur.

## Kabul ve regresyon

Yeni test_context_lifecycle.py: 11 test. Bağsız gürültü, required parent closure,
opsiyonel analitik atalar/receipt çocukları, aynı isimde anlamlı/unknown/negative
kayıtların korunması, exit code/failure türleri, negative terminal, 1000 ilgisiz
lifecycle arasında analitik kayıtlar, working_state, deterministik manifest ve
eski sürüm doğrulaması/version mismatch reddi kapsanır.

Mevcut dynamic_context 31 testi ayrıca yeni /2 ile çalışır: yabancı RUN/target,
corrupt source, manifest commit hatası, citation/CloudConsent, üç gerçek worker
SIGKILL noktası (provider scripted), completed replay'de sıfır dispatch,
rezervasyon ve duplicate kayıt dahil. Eski /1 manifest testinde rank yeniden
çağrılırsa hata veren kontrolle pinned projection doğrulanır.

İlk geniş koşu son failure-type daraltmasıyla çakıştı; critic_routing SIGKILL
resume testinde gerçek code/config pin reddi oluştu ve source_unchanged=false
kaydedildi. Bu koşu temiz başarı sayılmadı; logları tutuldu. Son kaynak sabitken
tam paket stable-regression altında yeniden çalıştırıldı: **92 paket, 1481 test;
1479 başarılı, 0 hata, 2 mevcut skip**. Kaynak hash sabitliği doğrulandı.

Değişen mevcut kaynak yalnız app/rea_context.py. Yeni test, rapor/manifest ve
izole modelsiz karşılaştırma artefaktları eklendi. SDK production admission
blocked, GUI Thinking kilidi, Responses ve normal role factory korunur.
Gerçek inference, Ghidra veya cloud çağrısı **0**. Model yükleme/ayar değişikliği,
VM, Procmon, OAuth, turnuva, kurulu 0.4.0 işlemi yok. Tarihsel kanıtlar hash ile
karşılaştırıldı; silinen dosya yok. Commit/push yapılmadı.

## Daha büyük çok aşamalı analiz için kalan temel engeller

- Context-policy henüz child-model routing/mirrored frozen_input ve geniş hybrid
  artefakt geri çağırma yollarına uçtan uca bağlanmadı.
- Bounded byte/excerpt yaklaşımı ve aynı run'ın tam taranması büyük artefaktlar ve
  çok uzun görevlerde sınırlıdır; daha büyük ölçek veya saatler süren soak kanıtı yok.
- Gerçek karma çok aşamalı workflow'nun bu yeni context sürümüyle canlı kabulü
  yapılmadı; tek Analysis canlı kabulü ve scripted recovery ayrı kalır.
- Code-version migration ve bağımsız Thinking/hard-cap attestation eksikleri
  devam eder; bu filtre bunları çözmüş sayılmaz.

Bu paket sonrasında yeni küçük iyileştirme zinciri veya yeni inference deneyi
başlatılmadı. Mevcut store/receipt/coordinator üstünde kalma tercihi korunur.
