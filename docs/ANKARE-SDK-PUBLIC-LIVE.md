# AnkaRe — Public SDK gerçek Analysis kabulü

2026-11-20; feat/local-orchestration-core, HEAD 4a328ed. Commit/push yok.
Kanıt kökü: work/ankare-sdk-public-live-20261120/.
Manifest: ANKARE-SDK-PUBLIC-LIVE-EVIDENCE.json.

## Sonuç

**Public-only SDK 2.0.0 köprüsü, gerçek gemma4-12b Analysis/on çağrısında
experimental_decision_only kapsamında kabul edildi.** Tam JSON karar ve yerel
admission geçti, pozitif /2 receipt oluştu, iki offline completed replay aynı
sonucu bağlantısız döndürdü. Bu kabul normal role-policy veya üretim etkinleştirmesi
değildir. **Production admission blocked; server configuration ve hard-cap
enforcement not_verified** olarak kaldı.

RUN_ID: **66df19db6fd14ad0b9c24399d9c1a027**.
Ledger inference request:
4692cd4d77b6e9ded59b53ae58c6dc85e0afd089ab91fa77b2110653abb76770.
Immutable run config:
c137031efff0c26ca01d73cebf34d8f00def036c00807e969ea77b36ba3707f2.

## Ön koşullar ve sabit görev

Gerçek SDK 2.0.0 mevcut dist/index.cjs girişinden kullanıldı; yeni bağımlılık
kurulmadı. LM Studio 0.4.28+2 runtime artifact hash'leri önceki kabul ile aynı.
Salt okunur preflight yalnız public listLoaded(), getModelInfo(), getLoadConfig()
ve getBasePredictionConfig() kullandı; otomatik model yükleme yöntemi yoktur.

Model gemma4-12b / Q4_K_M, yüklü context 47360, istemci context bütçesi 16384.
Specific instance reference agFGmxC9sHuhK5OQQcdMa63k. Önceki internal 1024
koşusunun SDK/model snapshot'ı, preflight ve postflight tam eşittir.
Model yükleme/boşaltma, global ayar veya chat template değişikliği yapılmadı.

Önceki a588813acd674922980eb6db3327335b kabulüyle aşağıdakiler birebir aynıdır:

- Analysis görev/role prompt mesajları ve kanıt excerpt'ları.
- Tam authoritative decision_schema(), citation/admission ve TaskContract.
- transform(4), required_engine=ghidra, alternatif yok.
- enableThinking=true, reasoningBudget=1024, maxTokens=4096 ve structured schema.
- SDK model/instance/config snapshot'ı ve bütün diğer prediction seçenekleri.

Yalnız yeni public boundary/transport/politika/provenance bağlamı yeni run'a
aittir. Public politika açık experimental_decision_only; default blocked politikası
sessizce aşılmadı. Public bridge hash'i immutable konfigürasyondadır.

Messages SHA256: 19c3e26e7e5af69eef3ff68857a5927bc23d9486b3adc8dbd1d28bd489295c89.
Tam schema SHA256: aa864556c13dd06a0c963f5ecfb4314d629472eba72b3061c17dff3869b06105.
TaskContract SHA256: f27efca5d5c65cc5b96aaf2fabafa2d50c7ece76c6b858c956cae44ee333ee55.
Hedef SHA256: 681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a.

Önceki gerçek Ghidra/ELF evidence kayıtları salt okunur SQLite sorgularıyla
source run/ref/target/payload hash üzerinden yeniden kontrol edildi. Yeni native
analiz veya hedef yürütmesi yapılmadı; önceki sınırlı bağımsız transform(4)=19
kanıtı kullanıldı.

## Canlı kabul öncesi bulunan dar kusur

Kaynak incelemesi ve modelsiz fixture, başarılı public terminalde nested receipt'in
supplied_configuration bilgisinin dolu, üst response provenance'ın ise None ve
eski local-invocation durumunda kalabildiğini gösterdi. Gerçek model çağrısından
önce düzeltildi. app/rea_sdk_public_experiment.py terminal emit'i artık üst teslim
bilgisini public_result_returned ile günceller. tests/test_sdk_public.py'daki
mevcut pozitif test iki seviyenin eşitliğini ve server status'unun not_verified
kalmasını kontrol eder. Validator/schema/authority/bütçe gevşetilmedi.

provenance-repro-before.json ve provenance-repro-after.json bu modelsiz
kusur/düzeltmeyi ayrı saklar. Tarihsel receipt'ler değiştirilmedi. Başlangıç
tam paket ve dar düzeltme sonrasında sabit kaynakla tam paket ayrı çalıştırıldı;
ikisi de 1386 passed, 0 failed, 2 skipped. Yalnız son kaynak canlı kabulde kullanıldı.

## Public sınır, ACK ve receipt

Gerçek akışta ready, submission, invocation_started, fragment ve terminal
event'leri gözlendi. Public bridge AnkaRe tarafından SDK'nın private port'una
veya createChannel metoduna erişmez/müdahale etmez. Deprecated raw result
predictionConfig/loadConfig ve WIP fragment isStructural okunmaz. SDK'nın kendi
iç transport uygulaması public .respond() çağrısının doğal parçasıdır; bunun
çalışmaması gibi bir iddia yoktur.

İstenen messages/options ile public metoda verilecek immutable arguments
birebir eşit kaydedildi. ACK protokolü, submission SQLite observer commit'i
tamamlanmadan respond'a geçmez. Gerçek evidence sırası:

| Evidence | Kayıt |
| --- | --- |
| #1–#3 | Hash doğrulanmış önceki ELF/Ghidra/Planner kaynakları |
| #4 | sdk_submission_committed, prepared_not_invoked |
| #5 | public_invocation_started, local boundary; ağ teslimi ispatı değil |
| #6 | inference_terminal_v2 |
| #7 | inference_outcome_v2 |
| #8 | operation_receipt |

#4 timestamp'i #5'ten, #5 de #6'dan önce. Kaynak/pin'li ACK protokolü ve
kalıcı event'ler birlikte değerlendirilir. requested/supplied tam konfigürasyonları
ve request kimlikleri üst response ile terminal receipt'te tutarlıdır.
Server-applied configuration bağımsız doğrulanmış değildir.

Process trace bir başarılı Node exec'i gösterir. Strace varsayılan string sınırı
bridge argv yolunu kısalttığından trace tek başına tam dosya yolunu kanıtlamaz.
Public bridge seçimi sabit runner public=True yolu, pin'li public CJS hash'i ve
ayrı public protocol event'leriyle bağlanır. Sırf trace'i iyileştirmek için ikinci
inference yapılmadı. Public kaynak saflık testleri de tam pakette geçti.

## Gerçek karar ve usage

Terminal stopReason=eosFound. Ayrı reasoningContent ve doğrudan JSON
nonReasoningContent üretildi. Çit temizleme, JSON çıkarma, repair veya fallback
yapılmadı. Tam schema, citation, TaskContract ve I/O'suz admission geçti.
Karar: sufficient, actions=[], transform(4)=19; evidence_refs=[1,2,3], claim
refs=[1,2]. Genel goal_verified=false korunur. Tek Analysis kararıdır; yeni
Planner/Critic zinciri veya bütün program ispatı olarak sunulmaz.

| Ölçüm | Değer |
| --- | ---: |
| Provider input | 1754 |
| Provider output, reasoning dahil | 568 |
| Provider total | 2322 |
| SDK approximate reasoning | 342 |
| Kesin reasoning | Bilinmiyor, null |
| Muhafazakâr token rezervasyonu | 20480 |
| Model / attempt rezervasyonu | 1 / 1 |
| Coordinator süre rezervasyonu | 240000 ms |
| Provider totalTimeSec | 13.018432 |

Provider toplamları ile yaklaşık fragment ölçümü ayrı tutuldu. Reasoning output'a
yeniden eklenmedi. SDK response ID veya HTTP request ID sunmadı; uydurulmadı.
SDK request SHA256, operation request ve RUN_ID birbirinden ayrı kaydedildi.
Bütçe zorunlu kesmesi yaklaşık 342 token veya kapanış işaretinden çıkarılmadı.

Gerçek kullanım: **1 yerel inference, 0 cloud, 0 native dispatch, 0 retry,
0 repair/fallback, 0 model load/unload**. SDK/snapshot sorguları salt okunurdur,
inference değildir. Süre sınırı 240 saniye aşılmadı.

## İki çevrimdışı completed replay ve regresyon

Aynı RUN_ID iki ayrı süreçte açıldı. First/replay-1/replay-2 JSON sonuçları,
task/evidence/checkpoint/import hash'leri ve rezervasyonlar eşittir. Her replay:
strace 0 connect ve 0 Node exec; yeni SDK discovery/HTTP/WebSocket, inference,
token/model/süre rezervasyonu veya duplicate evidence yoktur. Task=1,
attempt=1, evidence=8, checkpoint=4, import=0. SQLite integrity_check=ok,
foreign_key_check boştur. Bunlar gerçek pozitif completed replay'lerdir.

Son sabit Python+CJS kaynakla tam Linux/offscreen paket:
**87 suite, 1388 test; 1386 passed, 0 failed, 2 skipped**.
Skip'ler önceki blocked Codex native-probe testleri. Yeni gerçek çağrı bu modelsiz
test sayısına eklenmedi. Kaynaklar canlı kabul/replay boyunca değişmedi.

## Önceki internal 1024 ile karşılaştırma

| Ölçüm | Internal 1024 | Public 1024 |
| --- | ---: | ---: |
| Provider input | 1754 | 1754 |
| Provider output | 845 | 568 |
| Provider total | 2599 | 2322 |
| Approximate reasoning | 609 | 342 |
| Kesin reasoning | Bilinmiyor | Bilinmiyor |
| Karar/admission | Geçti | Geçti |

Bunlar ayrı generation'lardır. Farklardan transport'un reasoning'i azalttığı,
daha hızlı/ucuz olduğu veya hard-cap'in uygulandığı sonucu çıkarılamaz. Turnuva
ve model performans puanlarına ekleme yapılmadı. Eski internal KV gözlemi yeni
public server-config doğrulaması gibi kullanılmadı.

## Koruma ve sonraki mimari adım

1164 önceki dosya kontrol edildi; yalnız izinli iki kaynak dosyası değişti.
Tarihsel receipt/evidence/rapor dosyaları, normal factory/Responses/GUI kodu aynı.
Model instance, load config ve default prediction config öncesi/sonrası eşit.
Production admission blocked, server attestation ve hard-cap not_verified kaldı.
LM Studio ayarları, turnuva, 0.4.0, OAuth, VM'ler ve Procmon korunmuştur.
Commit/push yapılmadı.

En değerli sonraki adım yeni inference denemelerini çoğaltmak değil, mevcut
rea_model_capabilities.py ve role-policy üzerinde **kanıt kapsamına bağlı yetenek
ve gereksinim sözleşmesi** tasarlamaktır. Requested, SDK handoff, yerel karar
doğrulaması, provider bildirimi ve bağımsız enforcement kanıtı ayrı durumlar ve
evidence referanslarıyla tutulmalı; görev istediği güvence yoksa admission
reddetmelidir. İkinci router/store gerekmez.

Bu canlı kabul public veri/receipt yolunun çalıştığını gösterir; public API'nin
sunmadığı attestation veya hard-cap sinyalini eklemez. SDK reasoning seçenekleri
experimental, instance metadata kimliği ve rawTools seçeneği düşük seviyeli /
deprecated niteliktedir. Bu sınırlar normal rol bağlamasından önce açıkça
çözülmeli; kullanıcıya verified diye sunulmamalıdır. Sonraki sözleşme çalışması
orta-yüksek zorlukta, GPT-6.1 Sol / High ile uygundur; bu tur uygulanmadı ve yeni
inference deneyi önerilmedi.
