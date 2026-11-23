# AnkaRe — SDK 2.0.0 birleşik reasoning + structured kabulü

2026-11-20; `feat/local-orchestration-core`, HEAD `4a328ed`.
Commit/push yapılmadı. Kanıt kökü: `work/ankare-sdk-combined-20261120/`.
Manifest: `ANKARE-SDK-COMBINED-EVIDENCE.json`.

## Karar ve doğrulama sınırı

**Tek gerçek Analysis/on isteğinde açık Thinking, ayrı reasoning bütçesi ve
tam JSON Schema aynı SDK prediction kanalında kabul edildi. Ayrı reasoning
çıktısı ve geçerli JSON karar gözlendi; yerel authoritative schema, citation,
TaskContract ve admission kabulü geçti. Bu sınırlı bir kabul testidir.**

Reasoning yaklaşık 609 token ile 1024 sınırının altında doğal biçimde bitti.
Runtime'ın etkili prediction config'i 1024 bütçesini gösteriyor; ancak sınır
tüketilmediği ve ayrı bir budget-exhaustion sinyali olmadığı için **1024'te
zorunlu kesmenin gerçekten uygulandığı bu testte kanıtlanmadı**. Nihai cevap
garantisi, SDK/off desteği ve diğer rol/ayar kombinasyonları doğrulanmış değildir.
Mevcut Responses varsayılanı ve GUI Thinking kilidi korunmalıdır.

## Ön koşullar ve SDK bağlantısı

Kullanıcı Gemma'yı manuel yüklemişti. Node 22.22.1 ile mevcut SDK 2.0.0 kopyası
ve LM Studio 0.4.28+2 daemon bağlantısı salt okunur doğrulandı. SDK paketinin
`main=dist/index.js` girişi mevcut değildi; ilk standart require denemesi
MODULE_NOT_FOUND verdi, inference başlamadı. Mevcut `dist/index.cjs` girişinin
açık kullanımı çalıştı; paket değiştirilmedi veya bağımlılık kurulmadı.

SDK konumu, operatörün deney profilindedir; kaynak koda kullanıcı/model yolu
sabitlenmedi. Giriş dosyası SHA256:
`3ce32f7052f671be6797e00104d7ad295cd1a08714895bbe599c22462de1dc07`.
Package SHA256:
`82d692923dbd073fe4b164958dbabe8249f7c4d320ce75e05c3b346491ddf92b`.

Yalnız `listLoaded()` sonucundan dönen belirli LLM nesnesi seçildi:

- Model/API identifier: `gemma4-12b`; quantization Q4_K_M.
- Instance reference: `agFGmxC9sHuhK5OQQcdMa63k`.
- Yüklü context: 47360; istemci context bütçesi: 16384.
- Model, yükleme config'i ve base prediction config'i öncesi/sonrası aynı.

Canlı köprü `.model()`, `.act()`, load/unload, plugin, MCP veya shell aracı
kullanmaz. `.respond()` history ve structured JSON Schema ile stateless
prediction yapar; Responses `store=false` parametresi SDK'ya uydurulmadı.
Inference öncesi `listLoaded()`/config karşılaştırması aynı instance'ı doğrular.

## Değişen kaynaklar ve mimari

- `app/rea_sdk_bridge.cjs`: sabit, incelenmiş JSON-stdin/JSONL köprüsü. Tek
  predict kanalı; açık Thinking, 1024 reasoning, 4096 toplam çıktı, structured
  JSON Schema, tools=none ve toolChoice=none. Kendi parent worker'ı ölürse
  yalnız köprü çıkar; uzak inference'ın sonucu bilinmiyorsa yeniden göndermez.
- `app/rea_sdk_reasoning_experiment.py`: yalnız opt-in adapter; mevcut
  `complete(messages,schema,check,timeout)` sözleşmesini korur. Stream/terminal,
  instance/config, etkili parametreler ve usage doğrulanır. JSON, SDK'nın
  ayrı nonReasoningContent alanının bütünü olarak parse edilir; çit temizleme,
  JSON çıkarma, repair veya fallback yoktur.
- `app/rea_usage_measurement.py`: yeni SDK terminali için
  `rea.usage-measurement/1`; kesin provider toplamları ile yaklaşık/bilinmeyen
  reasoning ayrımı. Yaklaşık sıfır bile kesin sıfıra dönüştürülmez.
- `app/rea_inference_receipts.py`: yalnız sürümlü ölçümün usage_summary'de
  desteklenmesi. Eski /2 terminalinde yeni alan yoksa eski muhasebe aynı kalır.
  Eksik kesin reasoning toplamı null olur; yaklaşık değer ayrı listelenir.
- `tests/sdk_combined_live.py`: sabit bir Analysis kabul koşusu ve iki offline
  replay; mevcut RunCoordinator, MeteredAdapter, TaskStore, EvidenceStore,
  routing.inference.v2 ve I/O'suz admission callback yeniden kullanılır.
- `tests/test_sdk_reasoning.py`: 31 modelsiz regresyon.

Normal rol factory, Responses/Native REST/OAuth adapterleri, GUI, scheduler,
authority veya fallback yolları değiştirilmedi. /1 ve /2 receipt kimliği
üretimi değiştirilmedi; eski SQLite satırları migrate edilmedi veya yeniden
yorumlanmadı. Yeni ölçüm sürümü adapter kimliğinde ve terminalde açıkça yer alır.
RunCoordinator'ın mevcut code/config pin kontrolleri gevşetilmedi.

SDK'nın public `.respond()`/listLoaded/model-info/config yöntemleri kullanıldı.
Gerçek gönderilen config'i gözlemek için SDK 2.0.0'ın iç `port.createChannel`
metodu değiştirilmeden ileten bir gözlem sarmalayıcısıyla izlendi. Bu iç erişim
kararlı bir public API değildir; sürüm/hash pin'i olan kabul köprüsüyle sınırlıdır.

## Gerçek kabul

RUN_ID: **a588813acd674922980eb6db3327335b**.
İstek kimliği:
`38238ddb9eb4b633812977b38582c485763233963422973a1684f0301f9adf72`.
Immutable config:
`2b921700c992ec0d39bed5ec1b67e3039caf5b4a6c3c2c716a198c9f87b767d9`.

Önceden hash/doğrulama kayıtları kontrol edilmiş ELF hedefi:
`681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a`.
TaskContract: transform(4), required_engine=ghidra, alternatif yok.
Yeni analiz dispatch'i yapılmadı. Önceki gerçek Ghidra #47 ve bounded
ELF/objdump claim_verdict #71 ile kabul edilmiş Planner kaydı salt okunur
SQLite sorgularıyla doğrulandı. Yeni evidence #1–#3'e kaynak run/ref/hash
bağlantılarıyla aktarıldı. Hedef çalıştırılmadı.

Gerçek Analysis talimatı ve tam `decision_schema()` kullanıldı. Şema actions,
claims veya evidence seçenekleri test kolaylığı için daraltılmadı. Yeni prompt
kimliği ve tam schema/messages hash'i immutable konfigürasyona sabitlendi.

| Kontrol | Gözlenen sonuç |
| --- | --- |
| SDK/runtime parametre kabulü | Tek predict; etkili config'te Thinking=true, budget=1024, max=4096, aynı tam schema |
| Reasoning | Ayrı reasoningContent; yaklaşık 609 token; ayrı kapanış işareti |
| Sert bütçenin zorlanması | Sınır tüketilmedi; zorunlu kesme kanıtlanmadı |
| Son JSON | Tek, doğrudan geçerli JSON nesnesi; çit yok |
| Karar/admission | Geçti; transform(4)=19, refs=[1,2,3], claim refs=[1,2], actions=[] |
| Model assessment | sufficient; genel goal_verified=false |
| Terminal | SDK success sonucu, stopReason=eosFound |
| Yerel/cloud/native dispatch | 1 / 0 / 0 |
| Retry/repair/fallback/model yönetimi | Hepsi 0 |

Kararın 19 iddiası önceki bağımsız bounded ELF kanıtıyla aynı değerdir; yeni
bağımsız araç çalıştırması veya bütün program ispatı olarak sunulmaz.

| Usage / rezervasyon | Değer |
| --- | ---: |
| Provider input | 1754 |
| Provider output, reasoning dahil | 845 |
| Provider total | 2599 |
| Kesin reasoning kullanımı | Bilinmiyor, null |
| SDK fragment reasoning tahmini | 609, approximate |
| Muhafazakâr token rezervasyonu | 20480 |
| Model / attempt rezervasyonu | 1 / 1 |
| Coordinator süre rezervasyonu | 240000 ms |
| Provider totalTimeSec | 21.966606 |

Fragment toplamı provider output toplamıyla birebir eşit varsayılmadı;
SDK tokensCount yaklaşık ölçümdür. Reasoning tekrar output'a eklenmedi.
SDK bir response ID veya sunucu request ID vermedi; bunlar uydurulmadı.
İstemci request kimliği ile server kimliği birbirinden ayrıdır.

Evidence #4 gerçek gönderim gözlemi, **#5 inference_terminal_v2**,
**#6 inference_outcome_v2**, **#7 operation_receipt**. Task=1, attempt=1,
checkpoint=4, import=0. Başarılı karar ve terminal muhasebesi ayrı kayıtlardır.

## İki çevrimdışı completed replay

Aynı RUN_ID iki ayrı süreçte yeniden açıldı. First/replay-1/replay-2 JSON
sonuçları bütünüyle eşit; TaskStore/EvidenceStore/checkpoint/import hash ve
sayıları aynı. İki strace kaydında da **0 connect**: SDK/model/catalogue HTTP
veya WebSocket bağlantısı yok. Yeni model/token/süre rezervasyonu ve duplicate
evidence oluşmadı. SQLite integrity_check=ok; foreign_key_check boş.

## Modelsiz doğrulama ve başarısız başlangıç

İlk baseline sandbox içinde yedi suite'te yerel Unix/TCP socket açma
PermissionError'ları verdi; kayıtlar baseline-regression altında korundu.
Kaynak değişikliğinden önce gerekli fixture socket erişimiyle baştan çalıştırılan
baseline: **84 suite, 1307 test; 1305 passed, 0 failed, 2 skipped**.

Yeni 31 test; gerçek SDK serialization'ının ağsız interception'ını, tam schema
korunmasını, yanlış instance/model/config, eksik/çelişkili usage, fenced/missing
JSON, schema/admission/engine/citation reddi, cutoff ve ikinci dispatch yasağını
doğrular. Scripted provider akışında gerçek yerel SIGKILL testleri yapılmıştır:
in-flight unknown, terminal witness sonrası kesinti ve kalıcı receipt sonrası
kesinti. Terminal witness tek başına başarılı karara yükseltilmez. Bunlar
**gerçek model inference sırasında SIGKILL testi değildir**.

Son tam paket: **85 suite, 1338 test; 1336 passed, 0 failed, 2 skipped**.
Skip'ler önceki blocked Codex native-probe opt-in testleridir. Tam test sonrasında
canlı kabul ve replay boyunca app/tests kaynak hash'leri değişmedi.

## Koruma ve sonraki karar

Önceden var olan 1284 source/rapor/historical kanıt dosyası karşılaştırıldı.
Yalnız izinli receipt kaynak dosyası değişti; tarihsel kanıtlar aynı kaldı.
Model instance, load config ve base prediction config öncesi/sonrası eşit.
Turnuva, 0.4.0, OAuth, VM/Procmon, LM Studio ayarları ve model yükleme durumu
değiştirilmedi. Commit/push yoktur.

Teknik öneri: Responses varsayılanını koru; bu köprüyü normal rol paneline
henüz bağlama. Üretime geçişin somut açıkları: sert reasoning cap'inin
tüketilerek doğrulanması, transport'tan kesin reasoning usage elde edilmesi
veya eksikliğinin UI/raporlarda doğru taşınması, public/stabil SDK transport
gözlemi ve diğer rol/ayar kombinasyonlarının ayrı kabulüdür. Tek başarılı çağrı
başka inference açma gerekçesi değildir. Daha büyük toplam token limiti veya
prompt talimatı bu açıkların yerine geçmez. Sıradaki dar çalışma orta-yüksek
zorlukta; GPT-6.1 Sol / High uygundur, ayrı kapsam ve çağrı izni gerektirir.
