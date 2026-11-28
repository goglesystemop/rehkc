# AnkaRe — Reasoning Phase 2: yerel Responses kabulü

2026-11-19; `feat/local-orchestration-core`, HEAD `4a328ed`.
Commit/push yok. Önceden değiştirilmiş çalışma ağacı korundu.
Kanıt kökü: `work/ankare-local-responses-20261119/`.
İndeks: `ANKARE-LOCAL-RESPONSES-EVIDENCE.json`.

## Sonuç ve doğrulama sınırı

**Varsayılan yerel Responses transport'u ve AnkaRe karar kabulü geçti.
Gemma'nın açık `off/on` kontrolü blocked kaldı.** Gerçek inference sayısı
1 yerel, 0 bulut; native dispatch, model load/unload, repair ve retry 0.
GUI Thinking seçenekleri ve karma ajan bağlantısı etkinleştirilmedi.

| Ayar | Parametre kabulü | Authoritative karar kabulü | Reasoning gözlemi |
| --- | --- | --- | --- |
| Provider default; reasoning alanı yok | HTTP 200 + response.completed | Geçti, tek submit_decision | Ayrı reasoning item var; belirli ayarın uygulandığı doğrulanmadı |
| off | Blocked; gönderilmedi | Çalıştırılmadı | Doğrulanmadı |
| on | Blocked; gönderilmedi | Çalıştırılmadı | Doğrulanmadı |

Bu sonuç eski Chat Completions `reasoning_effort=none` isteğiyle eşdeğerlik
kanıtı değildir. Katalogdaki `default=on` eski veya yeni isteğe açık parametre
olarak uygulanmadı. Genel program ispatı yok; `goal_verified=false` korundu.

## Kurulu sunucu ve eşleme engeli

Kurulu uygulama paketinden sürüm **LM Studio 0.4.28+2**, CLI commit
`43d4b26` okundu. 127.0.0.1:1234 listener'ı mevcut LM Studio sürecine ait.
`technical-preflight.json` paket ve server bundle SHA256'larını kaydeder.
Sunucu veya model yeniden başlatılmadı.

Mevcut instance `gemma4-12b`, Q4_K_M, yüklü context 47360, bildirilen
maksimum 262144. İstemci bağlam bütçesi 16384; çıktı üst sınırı 4096.
Katalog `off/on`, default `on` bildiriyor. Bunlar metadata deklarasyonlarıdır.

[Resmî Responses belgesi](https://lmstudio.ai/docs/developer/openai-compat/responses)
gpt-oss için `reasoning.effort=low` örneği verir.
[Native chat belgesindeki](https://lmstudio.ai/docs/developer/rest/chat)
`reasoning=off/on` alanı farklı transport'a aittir. Bu bilgiler kurulu
Gemma sürümünde `off/on` değerlerinin Responses effort değerlerine nasıl
eşlendiğini kanıtlamaz. Yerel bundle obfuscated olduğundan oradan da güvenilir
model/sürüm sözleşmesi çıkarılmadı. `off→none`, `on→medium` gibi tahminler
gönderilmedi. Canlı yanıttaki reasoning echo `effort=null`; bu da eşleme kanıtı
değildir. Daha fazla çağrı yapmak bu bilgi eksikliğini çözmez.

## Dar uygulama

- Yeni `app/rea_local_responses.py`: açıkça oluşturulan `LocalResponsesAdapter`.
  Mevcut `complete(messages, schema, check, timeout)` ve LocalModelAdapter
  kuyruğunu kullanır. Eski adapter, rol factory'si ve UI değiştirilmedi.
- Yalnız `POST /v1/responses`; `stream=true`, `store=false`,
  `parallel_tool_calls=false`, tek işlem yürütmeyen `submit_decision`.
  Shell, MCP, alt ajan veya dış tools kabul edilmez. Otomatik probe yoktur.
- Mevcut `rea_wire_schema.project` kullanılır. Wire tanımında `strict=false`;
  provider grammar zorlaması kanıtlanmış sayılmaz. Tam authoritative schema,
  TaskContract ve mevcut `validate_decision` çıktıyı ayrıca doğrular.
  Provider'ın ifade edemediği sınırlar yerel kabulde korunur; yanlış çıktı
  düzeltilmez, reasoning/prose içinden karar JSON'u çıkarılmaz.
- SSE parser created/completed ID eşleşmesi, model, terminal status, tek
  function call, argument delta tutarlılığı, usage ve byte sınırını denetler.
  Reasoning ayrı tutulur; karar yalnız function arguments'tan gelir.
- Connect öncesi hata ile gönderilmiş/sonucu bilinmeyen istek ayrılır.
  Eksik/bozuk terminal olmayan stream `InferenceUnresolved` olur. Otomatik
  tekrar veya Chat Completions/OAuth fallback'i yoktur.
- Mevcut RunCoordinator, MeteredAdapter, evidence, reservation ve receipt
  kullanılır. Yeni scheduler, görev yöneticisi veya evidence store yoktur.

Opt-in adapter kimliği `rea.local-responses-acceptance/1` altında transport,
capability hash, server artifact hash'leri, reasoning tercihi ve bütçeleri
taşır. Bu, eski rol-policy `/1` veya `/2` anlamını değiştiren migration
değildir. Metadata snapshot'ı hâlâ eski adapter deklarasyonunu ve
`inference=not_verified` bilgisini taşır; yeni kabul ayrı receipt'tedir.
Yeni HTTP öncesinde instance/config/quantization ve kurulu server hash'leri
pin ile karşılaştırılır. Completed resume katalog GET'i gerektirmez.

Yeni `tests/local_responses_live.py` yalnız bu ayrı kabul profilini başlatır;
başarısız veya belirsiz profili otomatik yeniden göndermez. Panelden normal
görev transport'u olarak seçilemez. Yeni `tests/test_local_responses.py`
modelsiz regresyonları içerir. Bu turda mevcut hiçbir app/test/doc dosyası
değiştirilmedi; bu üç kaynak dosyası, bu rapor ve manifest eklendi.

## Tek gerçek kabul

RUN_ID: `df6db66c5e164bdfb684ac4cda3c467a`.

Yeni profil yalnız önceden doğrulanmış zararsız ELF'nin izinli kanıt
özetlerini kullandı. SHA256:
`681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a`.
Önceki karma kabul run'ı `b5ff2e70363141f1bcb3e506be3a2c15` içindeki
gerçek Ghidra #47 ve bağımsız ELF/objdump #71 salt okunur doğrulandı;
yeni depoda kaynak run/ref/hash bilgileriyle #1 ve #2 olarak kaydedildi.
Yeni native analiz veya executable yürütmesi yapılmadı.

TaskContract `transform(4)`, zorunlu `ghidra`, alternatif yok. Modelden yeni
analiz yerine sağlanan sonlu bulguyu değerlendirmesi istendi. Yanıt
`actions=[]`, `assessment=sufficient`, `transform(4)=19`, refs `[1,2]`;
eksik gereksinim yok. Bu dar şema kabulü genel program doğrulaması değildir.

- Gerçek model: **gemma4-12b**.
- Response ID: `resp_22c1238d918885ac631b10abbb977e265d0ff444e739b7db`.
- Tek karar call ID: `call_2265539170470000`.
- HTTP 200, `response.completed`, model eşleşmesi ve tam yerel şema geçti.
- Provider usage: input **1786**, output **430**, total **2216**;
  reasoning_tokens **430**. Bunlar provider'ın bildirdiği değerlerdir;
  bağımsız tokenizer ölçümü değildir. Reasoning alt kümesi ikinci kez
  output/total üzerine eklenmez. Function delta sayısı token sayısı değildir.
- 1 reasoning item ile function_call ayrı output item'larıdır. Terminal
  `store=false`, `previous_response_id=null` döndürdü. İstemci stateless
  kullanım ve receipt replay doğrulandı; server disk retention denetlenmedi.
- Sunucu HTTP request ID veya ayrı model_instance_id döndürmedi. Eksik
  değerler uydurulmadı. Model bağı, tek yüklü instance'ın pin'lenen ID'si ile
  response.model eşitliğine dayanır; model ağırlık hash'i kanıtı değildir.

Metered receipt #7, operation receipt #8, kabul sonucu #9. Tek kalıcı task
`routing-call/46cf252d0aa76b126dca5140d7f6a802317181318d2bcf6e1b640f6f2ece2c15`,
attempt=1, state=completed. Ledger model_calls=1 ve ihtiyatlı token
rezervasyonu=20480 korundu; rezervasyon gerçek usage ile karıştırılmadı.

## Completed resume ve kesinti testleri

Aynı RUN_ID iki ayrı süreçte completed resume edildi. İki resume da:

- Sıfır socket connect, dolayısıyla sıfır GET/POST/model isteği yaptı.
- Aynı response/karar ve evidence hash'lerini okudu.
- Evidence=9, task=1, attempt=1, checkpoint=2, import=0 değerlerini korudu.
- Yeni model/token rezervasyonu veya duplicate evidence üretmedi.

İlk/ikinci/üçüncü snapshot ve sonuç belgeleri eşit. `live-proof.json` kayıt,
receipt, SHA256 ve socket trace karşılaştırmalarını içerir. Koordinatörün
acquire/release fencing audit olayları beklenildiği gibi eklenir; bunlar
analiz tekrarı değildir. SQLite integrity_check=ok, foreign_key_check boş.

İlk resume tracing girişimi sandbox'ın ptrace kısıtına takıldı; worker bu
girişimde çalışmadı. Hata logu korundu, gerçek iki resume uygun tracing
izniyle ayrı loglarda yapıldı. Bu provider/protokol hatası veya inference
tekrarı değildir.

In-flight ve receipt-sonrası SIGKILL testleri **fixture worker + scripted
HTTP** ile yapıldı. Unknown yanıt tekrar gönderilmez; kaydedilmiş metered
receipt parent outcome yokken yeniden kullanılır. Bunlar bu tur gerçek
Gemma inference kesintisi olarak sunulmaz. Gerçek kabulün kurtarma kanıtı
yalnız completed resume'dur.

## Regresyonlar ve koruma

Başlangıç ilgili beş suite: **79 passed**. Yeni transport suite: **27 passed**.
Son sabit kaynakla tam Linux/offscreen regresyon: **78 suite, 1224 test;
1222 passed, 0 failed, 2 skipped**. Skip'ler mevcut blocked Codex native
probe testleridir. 314 app/test dosyasının hash'i koşu boyunca değişmedi.
KDE canlı testi veya Windows canlı testi bu aşamada yapılmadı.

Yeni testler serialization, stateless request, explicit değer reddi,
transport/capability/reasoning pin'i, bozuk SSE/terminal/usage/model/instance,
yanlış/mükerrer/MCP function call, prose rejection, timeout/byte/çağrı bütçesi,
schema/TaskContract/admission, yanlış fonksiyon/girdi/sayı/yetkisiz araç,
unknown outcome ve iki resume garantilerini kapsar.

İlk geniş koşu bir test fixture kusuru yakaladı: temel şemadaki paylaşılan
INTEGER nesnesine `expected_return.enum=[19]` eklenince argument item da
yanlışlıkla 19'a daralıyordu. Yalnız kabul fixture'ında nesne kopyası alındı;
validator gevşetilmedi, çıktı değiştirilmedi. İlk hata logları korunur.
Ara hatasız koşu sırasında kaynak değiştiğinden nihai kabul sayılmadı;
`final-regression/summary.json` son sabit-source sonucudur.

`preservation.json`: 469 önceki workspace dosyası, 26 GUI kabul artefaktı,
10 Faz1 artefaktı, 153 önceki karma dosyası ve 2310 tarihsel kayıt değişmedi.
Son salt okunur katalog kontrolünde Gemma profile/instance/config/capability
hash'i aynı. OAuth hesabı/refresh, turnuva, LM Studio ayarları, kurulu 0.4.0,
VM/Procmon veya GitHub üzerinde işlem yapılmadı.

## Sonraki aşamaya geçiş

Panelde role özgü açık reasoning seçeneklerini etkinleştirmek için önce
kurulu model/LM Studio sürümüne ait güvenilir Responses eşlemesi bulunmalı.
Sonra izinli dar off/on kabulü her ayarda parametre kabulü, geçerli karar ve
ayar etkisi gözlemini ayrı doğrulamalı; metadata veya başarılı default çağrı
tek başına yeterli değildir. Bu engel kapanmadan Thinking seçenekleri açılmaz.

Ardından mevcut rol politikasında opt-in Responses transport ve kabul
referansı sürümlenerek Planner/Analysis/Analyst Review/Critic için ayrı tercih
pin'lenebilir. Adapter paylaşımı transport+model/instance+config+reasoning+
capability kimliğinden yapılmalı; bütçeler ayrı kalmalıdır. Eski `/1` ve `/2`
run'ları yeniden yorumlamadan, completed replay'in çevrimdışı kalması ve
unknown inference'ın başka transporte atlanmaması şarttır. Yeni router veya
scheduler gerekmez. Bu genişletme bu tur uygulanmadı.
