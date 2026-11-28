# AnkaRe — rol bazlı in-flight kurtarma ve bulut bağlantı denetimi

2026-11-18; dal `feat/local-orchestration-core`, HEAD `4a328ed` ve mevcut
değiştirilmiş çalışma ağacı. Commit/push yapılmadı. Kanıt kökü reponun kardeşi
`work/ankare-role-recovery-cloud-20261118/` dizinidir. JSON indeks:
`ANKARE-ROLE-RECOVERY-CLOUD-AUDIT-EVIDENCE.json`.

## 1. Ortak mekanizma ve gerçek farklar

Planner'ın kod adı `planner`, Analysis'in `analyst`'tir. Her rol aynı
`LlmAnalysis.decide → RunCoordinator.execute(agent.decision) → _decide`
yolunu kullanır. Görev anahtarı `decision/<role>/<position>`; hedef, model,
authority, konfigürasyon ve kaynak kodu kimliği run'a pin'lidir. Input/schema
ilk kullanımda dondurulur. Model cevabı şema, causal citation, görev sözleşmesi
ve kimlik denetiminden geçmeden `agent_decision` veya native görev oluşturmaz.
Tamamlanan üst operation receipt'i yeni inference olmadan döner. Üst receipt
henüz yazılmamış olsa da kayıtlı `outcome-0/1` yeniden kullanılabilir.

| Yol | Issued / sonucu sahiplenen katman | Resume ve rol farkı |
|---|---|---|
| Doğrudan Planner/Analysis/olağan Critic | `decision-response/decision/<role>/<n>/issued-initial-<attempt>`, sonra `outcome-0` | Aynı `_decide`; rol talimatı, kaynak refs, şema ve downstream görev seçimi farklıdır |
| Tek format/citation repair | Aynı mantıksal karardaki sabit `issued-repair`, `outcome-1` | İlk ret silinmez; kayıp repair cevabı tekrar üretilmez; en fazla bir repair |
| Critic metin düzeltmesi | Aynı Critic karar yolu, ayrı `TEXT_CLAIM_CORRECTION` amacı | Sayısal/metinsel revizyon asıl yeterlilik kararının yerine geçmez |
| Critic no-actions kapanışı | Sabit `issued-closure`, aynı outcome/receipt | Kanıta bağlı tek kapanış; boş eylem listesi; kayıp yanıt `closing_response_unknown` |
| Stage DecisionRouter | Dış karar + `MeteredAdapter`ın `routing-call/<inference_hash>` ledger'ı | Planner/Analysis ve izinli Critic modelleri için aynı inference ledger; tamamlanmış cevap replay, belirsiz inference için reconciliation |
| Post-hoc QualityRouter | Modelin kendisi `MeteredAdapter` ile sarılır | Callback verilmemesi ledger olmadığı anlamına gelmez; inference receipt'ini adapter sahiplenir |

Metered inference hash'i child/logical identity, normalize mesajlar ve şemadan
üretilir. Kayıp `routing.inference` için otomatik recover adapteri yoktur;
`approval_required` ile durur. Yeni modele geçmek belirsizliği atlayamaz.
Critic ayrıca gözlem kapsamı, sayısal/narrative kalite ve bağımsız doğrulama
kapıları kullanır. Bu özellikler Planner/Analysis'e aynen atfedilmemiştir.

## 2. Bulunan gerçek kusur ve küçük düzeltme

Doğrudan ilk çağrıda worker ölünce önceki `issued-initial-1` kaydı varken
yerel compute task ikinci denemeye geçiyor, eski kod `issued-initial-2`
açarak modeli tekrar çağırabiliyordu. Critic kapanışına özgü sabit-key koruma
bunu olağan Planner/Analysis çağrılarında önlemiyordu.

Gerçek model çağırmayan, gerçek OS SIGKILL regresyonu düzeltmeden önce
**başarısız oldu: scripted dispatch 1 yerine 2**
(`before-fix-loss.log`). Bu sırada gerçek LM Studio isteği gönderilmedi.

Yalnız `app/rea_llm_orchestration.py` değişti:

- Aynı `_decide` koruması doğrudan ilk çağrılarda önceki issuance generation'ını
  da arıyor. Outcome ve kaydedilmiş failure raporu olmadan kalan issued çağrı
  `model_response_unknown` olarak kaydediliyor; HTTP yeniden gönderilmiyor.
- Kapanışın mevcut `closing_response_unknown` davranışı aynı ortak blokta
  korunuyor. Yeni görev yöneticisi, ledger veya role özel kopya eklenmedi.
- Explicit callback ledger'ı ve modelin `has_response` kabiliyetiyle gelen
  ledger ayrı tanınıyor. Cache varsa mevcut replay yolu; belirsiz metered
  inference varsa mevcut reconciliation kapısı kullanılıyor.
- Tamamlanmış cevap, geçerli repair, henüz issued edilmemiş çağrı ve
  kaydedilmiş transport-failure raporunun mevcut bounded explicit-resume
  politikası korunuyor. Son madde, aşağıdaki sınırlamaları taşır.

İlk geniş regresyon iki QualityRouter testini yakaladı: model doğrudan
MeteredAdapter olduğunda callback yokluğunu yanlış yorumlayan ilk değişiklik,
kayıtlı cevabı replay edemiyor ve eski approval yolunu bozuyordu.
`has_response` kabiliyeti aynı ortak blokta tanınınca iki hata giderildi;
mevcut 42 QualityRouter ve 10 yeni rol testi geçti. İlk başarısız geniş
paket `candidate-regression/` içinde korunmuştur; başarılı diye sunulmaz.

## 3. Regresyon kapsamı: neler gerçekten doğrulandı?

Başlangıçta ilgili sekiz paket **171/171**, gerçek model olmadan geçti.
Yeni 10 rol testi; Planner, Analysis, olağan Critic ve analyst-review ilk
cevabının kaybını, kabul edilmiş outcome ile üst receipt arasındaki kesintiyi,
issued öncesi/sonrası ayrımını, kaydedilmiş outage kurtarmasını ve metered
Analysis'in belirsizlikten model değiştirememesini kapsar. Bunlarda model
yanıtları scripted, SIGKILL ve SQLite/journal gerçek; canlı LLM kanıtı değiller.

Son uygulama kaynağıyla tam Linux paketi **71 paket, 1097/1097 test, sıfır
başarısız/atlanan** geçti (`final-regression/linux-full.json`). Mevcut
gözlem sürücüsü daha sonra metered rol için genişletildi; aynı sekiz
model kullanmayan gözlem testi yeni mode dahil yeniden geçti. Uygulama
modülleri `final-source-pin.json` ile sabit kaldı.

Önceki test adlarını kapsamlarının ötesine taşımamak gerekir:

- `test_durable_workflows` içindeki interrupted-model örneklerinden biri,
  yalnız bootstrap sonrası model çağrısı başlamadan coordinator'ı kapatır;
  HTTP üzerinden gerçek in-flight inference kanıtı değildir.
- Aynı dosyadaki model-outage testleri scripted exception ve bounded retry
  politikasını; completed-decisions testleri receipt replay'i kapsar.
- Decision/quality/critic routing SIGKILL regresyonları ledger kaybı ve
  tamamlanmış receipt replay'ini gerçek süreç kesintisi + scripted modellerle
  sınar. Fiziksel LM Studio bağlantısı kullanılmış gibi sunulmaz.
- Önceki gerçek Critic kapanış koşusu, sunucu task 13913 token üretirken
  yapılan kesintiydi; garantisi başlangıçta sadece kapanışa aitti. Bu tur
  yeni Critic isteği gereksiz yere çalıştırılmadı.

## 4. Gerekli üç canlı kesinti

Yalnız yüklü `gemma4-12b`, aynı LM Studio ve üç ayrı izole SQLite run'ı.
Yeni native/Ghidra/VM analizi yoktur. Kontrollü ön koşullar açıkça fixture
etiketlidir; bağımsız ELF/objdump iddia kontrolü gerçektir. Bu, yeni bir tam
otonom tersine mühendislik kabulü veya model kıyaslaması değildir.

Her koşuda gerçek POST gövdesinin tam `sendto` kaydı, benzersiz işaretle
eşleşen LM Studio sunucu logu, aynı server task için pozitif `n_gen`, orijinal
HTTP yanıt beklemesi ve kalıcı outcome yokluğu birlikte kontrol edildi.
Yalnız kendi worker PID'si SIGKILL edildi. Sonrasında sunucu aynı istek için
`Client disconnected. Stopping generation` kaydetti. LM Studio/model
durdurulmadı; instance metadata'sı değişmedi.

| Yol | RUN_ID | Server task / kesinti öncesi gözlenen n_gen | POST ilk / resume / resume | Sonuç |
|---|---|---|---|---|
| Planner, doğrudan | `49f5f81b5c7d4f10972ab5ee9910abe5` | 14052 / 132 | 1 / 1 / 1 | `model_response_unknown`, unresolved |
| Analysis, doğrudan | `0d8b432393f540cfb440f408796073ec` | 14191 / 131 | 1 / 1 / 1 | `model_response_unknown`, unresolved |
| Analysis, metered primary | `75263cc0bde34568ab53e18ad6b8e425` | 14329 / 131 | 1 / 1 / 1 | Ledger ve dış task `approval_required`, unresolved |

Toplam **3 gerçek model POST'u**, sıfır tamamlanmış model yanıtı,
resume'larda **0 yeni inference**, sıfır alternatif model ve native dispatch.
`models=1`, aynı primary profile ve `allow_load=false` ile metered testte
alternatif açılması engellendi. Readiness metadata GET'i model çağrısı gibi
sayılmadı. Token sayıları son tüketim değil kesinti öncesi gözlenen ilerlemedir.

Doğrudan roller: #6 request, #7 `model_response_unknown`, #8
`operation_receipt(result=[null,6])`. Bu receipt belirsizliğin işlenmesidir;
başarılı bir model cevabı değildir. Karar görevi yerel attempt 1→2 oldu,
ikinci resume'da 2 kaldı. Model rezervasyonu 1 ve token rezervasyonu 34816
değişmedi. Run `paused`, goal doğrulaması false tutuldu.

Metered Analysis: `routing-call/1799bdc2d926b56141060d5e0d17af53c323031e7062c7fcd1b4bfa503442ef9`
eksik inference receipt'i nedeniyle approval kapısında kaldı. Dış compute
task attempt 2, inference task attempt 1; model rezervasyonu yine 1 ve token
rezervasyonu 34816. Yerel wrapper'ın failed→approval_required geçişi yeni
inference değildir. Model değiştirme/probe/inference retry yapılmadı.

Her koşuda aynı RUN_ID, hedef SHA256, task/spec kimliği, önceki claim #4 ve
receipt #5, eski evidence payload/digest'leri ve checkpoint'ler korundu.
İki resume sonrası yeni gözlem/karar üretilemedi; SQLite integrity `ok`.
Journal owner/fence ve active-window bütçesi normal yaşam döngüsü gereği
değişebilir. Kayıp model yanıtı hiçbir koşuda yeniden üretilmedi veya başarılı
yanıt olarak kaydedilmedi.

## 5. Mevcut bulut yüzeyleri birbirinden farklı

### Codex CLI ve mevcut ChatGPT oturumu

Kurulu binary `~/.local/bin/codex`, **0.167.0**.
`codex login status`: ChatGPT ile giriş yapılmış. Auth modunda API key yok.
CLI `exec --json`, `--ephemeral`, `--output-schema` ve app-server JSONL
protokolü sunuyor. **Repo içinde Codex CLI Model Adapter veya Codex'i çağıran
üretim yolu yok**; CLI'ın kurulu olması AnkaRe entegrasyonu değildir.

Yalnız metadata için ayrı geçici CODEX_HOME/cache kullanıldı; mevcut auth
dosyasına geçici symlink, `refreshToken=false` ve auth-refresh origin'ine
izin vermeyen process-only ağ ayarı kullanıldı. Token kopyalanmadı/yenilenmedi;
orijinal auth hash'i değişmedi, symlink test sonunda kaldırıldı.
`initialize → account/read → model/list` çalıştı. Thread/turn/inference
başlatılmadı; AnkaRe bulut bağlantısı veya kullanıcı Codex config'i değişmedi.
Account metadata'sı **ChatGPT Plus** bildirdi. Model/list, CLI'ın bu bağlamda
seçilebilir olarak bildirdiği katalogdur; her modelde gerçek generation veya
kalan kota kanıtı değildir.

10 görünür model:
`gpt-6.2-sol`, `gpt-6.2-astra`, `gpt-6.1-terra`, `gpt-6.1-sol`,
`gpt-6-astra`, `gpt-6-sol`, `gpt-6-luna`, `gpt-5.6-sol`,
`gpt-5.6-terra`, `gpt-5.6-luna`.
Ek iki hidden kayıt: `gpt-reserve`, `codex-auto-review`; bunlar normal aday
diye önerilmez. Effort seçenekleri RPC yanıtındadır; Luna seçeneklerinde
`ultra` yokken diğer görünür modellerde listelenmiştir. Başka CLI sürümündeki
desktop cache'e veya sabit model isimlerine dayanılmadı. Kullanıcı cache'inde
0.169.0 metadata'sı bulunması, PATH'teki CLI'ın 0.167.0 olduğu gerçeğini
değiştirmez. Kota ve generation erişimi ayrıca doğrulanmış değildir.

Operasyonel not: izole app-server metadata başlangıcı arka planda remote plugin
senkronunu da denedi. İzin verilmeyen adresler process-only ağ ayarı nedeniyle
başarısız oldu; remote plugin skill'i veya yeni LLM provider kurulmadı. CLI kendi
beş bundled `.system` becerisini yalnız geçici profile açtı. Bu, ileride bir Codex sarmalayıcı
yapılırken gereksiz startup senkronlarının da kapatılması gerektiğini gösterir.
Metadata RPC başarısı, sınırsız/yan etkisiz bir CLI ajanı garantisi değildir.

Kullanıcının mevcut model katalog cache'i denetim sonunda 0.169.0 metadata'sından
0.167.0 / 18:54:50Z metadata'sına yenilenmiş görüldü; model ID listesi aynı kaldı.
İzole probe'un kendi cache'i ayrı ve 18:41:54Z damgalıdır. Sonraki kullanıcı
cache yenilemesinin hangi süreçten geldiği kanıtlanmadı; varsayım yapılmadı ve
cache eski içeriğe geri alınmadı. Her iki gerçek credentials dosyası hash'i
aynıdır; katalog cache değişikliği OAuth yenilemesi veya provider değişimi
olarak sunulmaz.

### AnkaRe'nin kendi ChatGPT OAuth transport'u

`rea_chatgpt.py`: AnkaRe'ye ait ayrı public-client OAuth kaydı, ayrı
`accounts.json`, PKCE/kimlik kontrolü, owner-only dosya ve refresh kilidi.
Codex credentials'ını uygulama kodu okumaz. Scopes içinde
`resource.invoke` ve `chatgpt.tokens.use.direct` gerekir. Transport
`api.openai.com/v1/responses` üzerinden SSE; `store=false`, genuine
`response.completed` zorunlu. Bu bir genel API-key adapteri değildir.

Mevcut AnkaRe kaydında bir aktif hesap ve refresh token var; yerel kayda göre
**access token süresi dolmuş**. `summary()` bile lock/chmod oluşturabildiğinden
audit salt okunur dosya metadata'sıyla yapıldı; `token()` çağrılmadı.
Refresh/login yapılmadı. Bu transport'un güncel modellerini veya bugün
başarılı generation yaptığını doğrulamıyoruz. Codex Plus oturumu bu ayrı
client/resource yetkisini otomatik kanıtlamaz. Token/parola rapora yazılmadı.

### Model adapter ve router uyumu / eksikler

`ChatGPTModelAdapter`, mevcut OAuth ResponsesTransport üstünden tek zorunlu
`submit_decision` function çağrısı ister; dönen JSON şemayla denetlenir.
Bu function native araç çalıştırmaz. `value/model/transport/usage` arayüzü
yerel adapter ile uyumludur; dolayısıyla roller model adına sabit değildir.
`HybridModelAdapter` yereli önce dener, izinli cloud'u bazı yerel adapter
hatalarında kullanabilir. Bağımsız sayısal hata tek başına bu transport
fallback'ini tetiklemez; kalite/stage router'ları ayrı mekanizmadır.

Mevcut izin katmanı hedef hash'i, goal aktarımı ve excerpt iznini denetler.
Salt yerel projection deneyi (`cloud-projection-audit.json`, 0 HTTP) şunu
doğruladı: `CloudConsent.project` şu yeni alanları **taşımıyor**:
`task_contract`, `critic_scope`, `operation_engines`, `observed_static_engines`.
No-actions ve gerekli evidence ID'leri korunuyor, excerpts izinsizken gizleniyor.
Host admission/şema kontrolü hâlâ zorunlu; ancak bulut modeline anlamsal kapsam
eksik gidebilir. Öte yandan constrained output şeması bazı fonksiyon/girdi
enum'larını taşıyabilir: yalnız excerpt gizlemeye bakarak tüm metadata'nın
gizlendiği söylenemez. İzinli minimum kapsam projeksiyonu tasarlanmalı.
**Bu tur cloud projeksiyonu veya transport kodu değiştirilmedi.**

Diğer sınırlar: OAuth ağ/plan kotası ve 429; adapter başına gate; SSE timeout
ve boyut sınırları; bu transport'ta server-side output token cap yok, karar
argümanı byte sınırı var. Hybrid tek logical submission sırasında yerel ve
bulut çağrısı yapabilir; persistent logical-call rezervasyonu her zaman
gerçek HTTP sayısıyla birebir değildir. Metered Ollama dropped-connection
worst-case retry'ını ayrıca bütçeler. Bu tur fiziksel çağrı sayısı yalnız
LM Studio için ispatlandı. Bulutta gerçek in-flight test/usage kesinliği
iddiası yoktur. Cloud modülü ayrıca Qt/POSIX auth bağımlılıkları taşır.

Resmî belgeler de ChatGPT abonelik erişimiyle API-key erişimini ayırır ve
model/effort listesinin client/hesaba göre sorgulanmasını önerir:
[Authentication](https://learn.chatgpt.com/docs/auth),
[App Server](https://learn.chatgpt.com/docs/app-server).
Bu belgeler mevcut AnkaRe OAuth kaydının bugün çalıştığının kanıtı değildir.

## 6. Kalan riskler ve önerilen sonraki geliştirme

Bu düzeltme **worker ölümü + issued var / outcome veya failure kaydı yok**
durumuna yöneliktir. Kaydedilmiş OSError/Timeout/MemoryError için mevcut
bounded explicit-resume politikası korunur; bir exception kaydı remote
inference'ın kesin başlamadığını kanıtlamaz. Sonraki sağlamlaştırmada
`failed_before_send` / `sent_outcome_unknown` ayrımının transport kanıtıyla
tanımlanması yararlıdır. Bu farklı failure sınıfı için sınırsız garanti
verilmez. Alternatif/cloud adayların tüm gerçek HTTP yolları test edilmiş
sayılmaz; kayıp sunucu sonucunu geri getirme/idempotency servisi eklenmedi.

Bulut için öneri: **mevcut Codex oturumuyla karar üreten sınırlı bir adapter**,
önce tasarım/uyumluluk kapısıyla. Zorluk yüksek; GPT-6.1 Sol / Extra High
uygundur: kimlik, veri aktarımı, alt ajan yetkileri ve kayıp yanıt semantiği
birlikte korunmalıdır.

Dar kabul kapsamı:

1. Model/effort seçimleri `model/list`'ten; ayrı Codex ve AnkaRe-OAuth profile
   kimlikleri. OAuth tokenını genel API key gibi kullanmamak/kopyalamamak.
2. TaskContract ve Critic scope için açık, minimum ve izinli projection;
   hash/schema/evidence bağlarını mevcut admission'da korumak.
3. CLI'ın bağımsız araç/shell ajanı olarak yetki kullanmasını engelleyen
   desteklenen capability kontrolünü doğrulamak. `--output-schema` yalnız
   final JSON şeklini sınırlar; tek başına shell yetkisini kaldırmaz.
4. Yeni scheduler yerine mevcut RunCoordinator/MeteredAdapter ledger'ı;
   gerçek provider çağrılarını ve bilinmeyen sonuçları ayrı kaydetmek.
5. Daha sonra açıkça izinli tek zararsız cloud karar kabulü ve lost-response
   testi. Şu an hiçbir bulut generation başlatılmadı.

Değişen üretim dosyası yalnız `rea_llm_orchestration.py`. Test sürücüsü ve
gözlem testi genişletildi; yeni 10 testlik rol dosyası ve bu rapor/manifest
eklendi. Eski sürücü/uygulama kaynakları `source-before-files/` altında
hash'leriyle arşivlendi; eski kanıt dosyaları değiştirilmedi. REA Desktop
0.4.0, VM'ler, snapshot/ağlar, Procmon, turnuva kayıtları ve kullanıcı bulut
credentials/config'i korunmuştur. Commit/push yoktur.
