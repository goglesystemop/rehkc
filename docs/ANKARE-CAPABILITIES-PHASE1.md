# AnkaRe — metadata keşfi ve reasoning sözleşmesi, aşama 1

2026-11-19; dal `feat/local-orchestration-core`, HEAD `4a328ed`.
Önceki dirty tree korunarak çalışıldı; commit/push yok.
Kanıt kökü: `work/ankare-capabilities-phase1-20261119/`.
İndeks: `ANKARE-CAPABILITIES-PHASE1-EVIDENCE.json`.

## Uygulanan kapsam

`rea_model_capabilities.py` saf metadata doğrulama/snapshot katmanıdır;
inference, OAuth, probe, model yönetimi veya model seçimi yapmaz.
`rea_role_policy.discover_local_models(base)` yalnız mevcut
`GET /api/v1/models` yanıtını okur. Envanter yüklü/yüklü olmayan sohbet
modellerini ve hatalı deklarasyonları ayırır; embedding'ler rol adaylarından
hariçtir. `local_catalog` yalnız geçerli yüklü snapshot'ları seçilebilir profile
dönüştürür. Hatalı veya çakışan instance kimlikleri seçilmez.

Snapshot içinde ayrı tutulur:

- Model key, loaded instance ID ve runtime config.
- Bildirilen quantization, yüklü context ve bildirilen maksimum context.
- `declared_reasoning`: metadata'da görülen allowed_options/default ya da unknown.
- `adapter`: mevcut legacy wire davranışı ve **boş** selectable_reasoning.
- `inference`: **not_verified**, reasoning_options **[]**.

Model adı veya architecture'dan destek çıkarılmaz. `reasoning_requested=off`
yalnız istemci talebidir; sunucuda gerçekten off uygulandığına dair kanıt
değildir. Metadata default=on mevcut isteklerin üzerine uygulanmaz. Sahte
inference-verification alanı, hash yeniden hesaplansa bile doğrulamada reddedilir.

`metadata-final.json`: 61 embedding olmayan kayıt, tek geçerli yüklü instance
`gemma4-12b`, Q4_K_M, yüklü context 47360, maksimum 262144, bildirilen
off/on, default on. Yeni inference yapılmadı. Bu değerler server metadata
gözlemidir; GGUF içeriği veya maksimum context inference kabulü değildir.

## Sürümlü politika ve istemci kimliği

Yeni panel belgeleri **rea.role-policy/2** üretir. Provider/transport,
capability_snapshot ve SHA256 profile eklenir. Hash kararlı ilgili içerik
üzerindedir; gözlem zamanı envanter zarfında kalır, her GET'te identity değişmez.

Reasoning tercihi çağrı/token bütçesinden ayrıdır:
`{mode: legacy, value: null}`. `provider_default` ve `explicit` tercihleri için
yapısal sözleşme ve ayrı paylaşım anahtarı hazırdır, ancak bu aşamada admission
yalnız legacy tercihi kabul eder. Bildirilen on/off veya başka seviyeler
çalıştırılabilir tercih olarak açılmaz. UI Thinking kutusu devre dışı kalır.

V2 adapter identity'sine **rea.decision-binding/2** eklenir: transport,
capability SHA256 ve reasoning tercihi. Bu alan istemci bağlamasıdır; provider'ın
uyguladığı reasoning seviyesi gibi etiketlenmez. Mevcut RoleModels aynı modelin
roller arasında paylaşımını profile + preference anahtarından yapar. İleride
farklı reasoning tercihlerinin adapter/call kimliği çakışmaz.

V2 metered request scope'u `/binding-v2/<adapter-identity-hash>` içerir. Mevcut
RunCoordinator konfigürasyonu rol politikasını ve adapter identity'lerini
dondurur. Metadata/config/policy/bütçe değişimi aynı RUN_ID resume'da reddedilir.
Yeni inference öncesi metadata yeniden keşfedilip aynı profile ile karşılaştırılır.
Instance, model key, config, quantization veya reasoning deklarasyonu değişimi
POST'tan önce durur; yeni değer sessizce benimsenmez, model yüklenmez.

## Geriye dönük uyumluluk

- **rea.role-policy/1** aynen okunur ve döndürülür; otomatik upgrade yoktur.
- V1 adapter identity'sine yeni binding alanı eklenmez. Eski request scope'u ve
  receipt anahtarları aynıdır; yeniden yorumlanmaz.
- UI eski kayıt açıldığında onun schema sürümünü koruyarak belgeyi gösterir.
- Eski profilde bilinmeyen model key/quantization yeni bilgi gibi uydurulmaz.
  Kaynak `legacy_profile`, bilinmeyen key null olur. Yeni bir job için böyle
  taşınan seçim güncel katalogla uyuşmazsa katalog yenilenip yeniden seçilmelidir.
- Mevcut code_identity koruması korunur: gerçek tarihsel run'ı değişmiş kaynak
  koduyla yürütmeye izin veren migration/bypass eklenmedi. Eski gerçek kabul
  kaydı yalnız offline açıldı. V1/V2 receipt replay testleri aynı kod kimliği
  altında ayrı fixture run'larında yapılır.

Eksik reasoning metadata'sı özel ayar açmaz. Eksik quantization/maksimum context
unknown/null olarak saklanır; bu alanlar sonradan değişirse pin eşleşmez.
Değişmemiş legacy istek yolu unknown reasoning için korunabilir; unknown bir
özellik on/off desteği veya inference doğrulaması olarak yükseltilmez.
Çelişkili default/options, bozuk context/quantization ve yinelenen instance
seçimi fail-closed reddedilir. Tamamlanmış receipt replay'i katalog GET gerektirmez.

## Wire ve kesinti güvenliği

Yerel `/v1/chat/completions` payload'u, JSON Schema, reasoning_effort=none,
max_tokens, usage ve timeout davranışı değişmedi. Aynı girdi/şema için V1 ve
V2 wire payload'larının eşitliği deterministik testle doğrulanır. OAuth
Responses isteğine reasoning alanı eklenmez; yeni transport yoktur.

Yeni kesinti testi parent-issued ile metered receipt arasındaki boşluğu
ayrıca sınadı. Dar ortak düzeltme:

- Tamamlanmış metered receipt, parent outcome henüz yokken yeniden açılırsa
  mevcut issued rezervasyonu kullanılır; inference/token ikinci kez ayrılmaz.
- Sonucu bilinmeyen routing inference, yeni parent rezervasyonundan önce
  mevcut RunCoordinator reconciliation yoluna gider; unknown/approval_required
  kalır. Yeni inference veya başka modele geçiş yapılmaz.

Yeni scheduler, evidence store veya recovery yöneticisi yoktur.
İlk denemelerde tuple/list fixture karşılaştırması, kaydedilmiş receipt sonrası
parent akışının devamı ve eski approval_required beklentisi hata verdi. Loglar
korundu; testler gevşetilmeden ortak akış düzeltildi. İlk geniş koşu bu eski
reconciliation regresyonunu yakaladı. Sonraki ara koşu hatasızdı fakat çalışma
sırasında kaynak değiştiğinden nihai kabul sayılmadı. Nihai sabit-source sonuç
manifestte ve `final-version-regression/summary.json` içindedir.

## Test ve kanıt

Başlangıç ilgili dört suite: 18 + 7 + 13 + 10 = **48 passed**.
Yeni `test_model_capabilities.py`: **25 modelsiz test**.
Son sabit kaynakla tam regresyon: **77 suite, 1197 test; 1195 passed,
0 failed, 2 skipped**. Skip'ler önceki blocked Codex native-probe opt-in
testleridir. 311 app/test dosyasının hash'i koşu sonunda başlangıçla aynıdır.

Kapsam: deklarasyon/adapter/inference ayrımı, unknown ve bozuk metadata,
default/options çelişkisi, duplicate instance, quantization/context/model key
değişimi, sahte verified alanı, gelecekteki preference anahtarı ayrımı,
legacy identity/key/policy uyumluluğu, config pin reddi, role bütçesi,
wire/usage eşitliği, OAuth fixture'ında reasoning parametresinin yokluğu.

Gerçek SIGKILL yalnız fixture worker'ında uygulanır; HTTP yanıtları scripted:
in-flight POST sonucu kayıp, metered receipt kaydedilmiş/parent outcome yok,
parent outcome kaydedilmiş. Her biri iki resume ile sınanır. Sonuç kayıpsa
receipt yok ve task unknown/approval_required; başarı üretilmez. Kaydedilmiş
yanıtta tekrar GET/POST veya yeni model/token rezervasyonu yoktur. Tamamlanmış
V1 ve V2 kararları iki resume'da aynı evidence/receipt/bütçeyi korur.

KDE/Wayland fixture testi `kde/proof.json`: gerçek visible Qt UI'da yeni V2
belge kaydı/açma ve önceki gerçek V1 kaydın kilitli offline görünümü geçti.
Python network bağlantısı yasak; yeni fixture için worker launch intercept
edilir. Bu test yeni gerçek inference kabulü olarak sunulmaz.

## Dosyalar ve ikinci aşama

- Yeni `app/rea_model_capabilities.py`: snapshot, keşif ve tercih sözleşmesi.
- `app/rea_role_policy.py`: sürüm ayrımı, katalog metadata'sı, factory/prepare pin'i.
- `app/rea_model_adapter.py`, `app/rea_cloud_adapter.py`: opt-in istemci binding
  identity alanı; inference payload'una dokunulmadı.
- `app/rea_role_models.py`: preference-sensitive paylaşım ve V2 request scope.
- `app/rehkc_role_panel.py`: yeni V2 belge üretme, eski belge sürümünü koruma.
- `app/rea_quality_routing.py`, `app/rea_llm_orchestration.py`: ortak mevcut
  issued/receipt/reconciliation boşluğunun dar düzeltmesi.
- Yeni `tests/test_model_capabilities.py`, bu rapor ve evidence manifesti.

İkinci aşama için hâlâ gerekenler: reasoning ile karar şemasını aynı anda
koruyabilen yerel transport serializer/parser; model/instance ve terminal yanıt
doğrulaması; reasoning tokenlarının çift sayılmadığı usage eşlemesi; açıkça
sınırlandırılmış gerçek kabul. `/v1/responses` bu ayrı çalışmanın adayıdır;
native `/api/v1/chat` mevcut schema sözleşmesinin yerine geçirilmedi. OAuth
seviyeleri de hesap/model/transport bazında ayrıca doğrulanmalıdır. Başarılı
genel bir response belirli Thinking seviyesinin kanıtı değildir.

Koruma: önceki GUI manifestinin 26 artefaktı, eski karma koşunun 153 dosyası ve
2310 tarihsel kayıt hash'leri aynı. Inference, OAuth refresh, model yönetimi,
turnuva, 0.4.0, VM/Procmon veya ayar değişikliği yok. Commit/push yok.
