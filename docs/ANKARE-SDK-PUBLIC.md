# AnkaRe — SDK public sınırı ve kalıcı karar teslimi

2026-11-20; feat/local-orchestration-core, HEAD 4a328ed. Commit/push yok.
Kanıt kökü: work/ankare-sdk-public-20261120/.
Manifest: ANKARE-SDK-PUBLIC-EVIDENCE.json.

## Sonuç ve kapsam

Internal gözlemden bağımsız, ayrı sürümlü public SDK köprüsü ve opt-in adapter
eklendi. Yeni yol port/createChannel, model specifier internals, deprecated
result predictionConfig/loadConfig veya WIP fragment isStructural okumaz.
Eski internal köprü byte olarak korunur; yalnız eski deney yolu tarafından
kullanılır. Normal rol factory/router, Responses varsayılanı ve GUI değişmedi.

**Public API ile aynı sunucu-konfigürasyon güvencesi sağlanamadığı için normal
üretim kullanımı blocked kalır.** Varsayılan public politika inference öncesi
not_sent ile reddeder. Sınırlı karar kabulü ancak immutable profilde açık
experimental_decision_only politikasıyla mümkündür; bu mod sunucu ayarlarının
doğrulandığını iddia etmez. Bu tur bütün kabul testleri mock/scripted'dır:
yerel/bulut inference, gerçek SDK/LM Studio keşfi, OAuth refresh, model yönetimi
ve native analiz çağrısı **0**.

## Public ve kararlı olmayan alanların ayrımı

Kurulu SDK 2.0.0 kaynak/declaration dosyaları salt okunur incelendi. Kullanılan
public yöntemler listLoaded(), getModelInfo(), getLoadConfig(),
getBasePredictionConfig(), respond(), prediction async iterator ve result'tır.
getBasePredictionConfig modelin temel ayarıdır; istek override'ının gerçekten
uygulandığını göstermez. Yeni yol bu gözlemi server attestation'a dönüştürmez.

PredictionResult'ın content/reasoningContent/nonReasoningContent/stats/modelInfo
alanları kullanılır. Raw result config alanları deprecated olduğundan yeni
yolda okunmaz. SDK'nın kendi public metin ayrıştırması kullanılır; AnkaRe JSON
ayıklama/çit temizleme yapmaz. Tüm final message authoritative şemadan geçer.

Instance sürekliliği model-info snapshot'ındaki instance reference ile fail-closed
korunur. Bunun SDK 2.0.0 metadata sözleşmesine bağlı ve düşük seviye/deprecated
kimlik niteliğinde olması ortadan kalkmış değildir: alan eksik/değişmişse alias'a
geçiş yoktur, çağrı bloke edilir. Reasoning seçenekleri de SDK'da experimental'dır.
rawTools=none açık araç kapatma seçeneği korunur; SDK bu public request alanını
da deprecated olarak işaretler. Dolayısıyla "public yüzey" bütün SDK özellikleri
için sınırsız kararlılık veya üretim hazır olma iddiası değildir.

## Üç ayrı konfigürasyon kavramı

| Kavram | Kaynak ve garanti |
| --- | --- |
| Requested configuration | Immutable run/profile, schema/messages hash'i, adapter kimliği ve mevcut inference binding |
| Supplied configuration | Public respond'a verilen tam messages/options için kalıcı teslim niyeti; public çağrı sonucu döndüğünde supplied_status=public_result_returned |
| Server-applied configuration | Bağımsız request-scoped public attestation yok: not_verified |

Sabit Node köprüsü önce aynı model/SDK snapshot'ını ve seçenekleri doğrular.
Ardından submission event'i gönderir ve parent ACK bekler. Python adapteri tam
arguments/model/instance/request eşitliğini kontrol eder; mevcut /2 operation
observer üzerinden model_provider_event SQLite'a commit edilir. Ancak observer
başarıyla döndükten sonra ACK gönderilir ve public respond çağrılabilir.

requested ve prepared/supplied durumları birbirine karıştırılmaz:
sdk_submission_committed kaydı prepared_not_invoked durumundadır. Sonraki
public_invocation_started yerel çağrı sınırını gösterir; ağ teslimi kanıtı
değildir. ACK/çağrı arasındaki kesintide sunucuya gönderildiği varsayılmaz;
belirsiz sonuç otomatik tekrarlanmaz. Eksik ACK veya observer commit hatasında
respond'un çalışmadığı gerçek Node + sahte SDK testiyle doğrulandı.

Başarılı SDK terminali, model kimliği ve bağımsız server-config doğrulaması
ayrıdır. Geçerli karar terminali /2 pozitif receipt üretebilir, fakat
configuration_verification ve budget_enforcement not_verified, production_admission
blocked kalır. Sunucu ayarı doğrulamasını zorunlu tutan varsayılan politika bu
sınırlı moda sessizce geçmez. Public adapter doğrudan durable observer olmadan
çağrılırsa da inference başlamaz.

## Kaynak değişiklikleri

- app/rea_sdk_public_bridge.cjs: yeni public-only köprü. Public SDK yöntemleri,
  immutable arguments, durabilite ACK'i, tek respond, bounded timeout ve parent
  öldüğünde yalnız kendi bridge sürecinin çıkması. Shell/MCP/act/model yönetimi yok.
- app/rea_sdk_public_experiment.py: farklı transport/adapter kimliği ve açık
  politika. Mevcut adapterin bütçe/serialization/observer temelini yeniden kullanır;
  internal event/receipt yeni public kanıt olarak kabul edilmez. Terminal/usage,
  model/instance, before/after model config, JSON/schema/admission korunur.
- app/rea_sdk_reasoning_experiment.py: yalnız ortak process runner'a explicit
  public bridge seçimi ve ACK protokolü eklendi. Legacy varsayılan protokol aynı.
- tests/sdk_combined_live.py: yalnız explicit sdk_boundary=public/1 profilinde
  yeni adapter/bridge hash'i seçilir. Eski profiller eski deney adapterini kullanır;
  bilinmeyen boundary reddedilir. Normal uygulama factory'si değildir.
- tests/test_sdk_public.py: 36 yeni modelsiz test.

Yeni scheduler, model router, EvidenceStore, TaskStore, metering veya yetki
sistemi oluşturulmadı. RunCoordinator/MeteredAdapter, routing.inference.v2,
admission_identity, /2 terminal/outcome/operation receipt ve mevcut usage ölçüm
sözleşmesi kullanılır. Bu tur receipt/metering/usage core kodu değiştirilmedi.
Yaklaşık reasoning kesin usage veya sıfır yapılmaz; output'a tekrar eklenmez.
Yeni boundary kimliği yeni request binding üretir; eski anahtarlar migrate edilmez.

## Doğrulama

Başlangıç legacy SDK 31/31 ve budget 14/14 geçti. İlk public fixture koşusunda
gerçek generator yerine list iterator verilmesi .close hatasına yol açtı;
fixture gerçek process runner sözleşmesine uygun generator yapıldı. Hata logu
korundu, validator/karar kabulü gevşetilmedi. Son public paket **36/36** geçti.

Testler şunları kapsar:

- Ledger/config/request binding kalıcı olmadan SDK respond'a geçilmemesi.
- Gerçek Node köprüsünde private/deprecated/WIP alanlara erişilirse hata veren
  sahte SDK; respond messages/options'ın immutable kayıtla birebir eşitliği.
- Varsayılan üretim politikası, eksik ACK, observer hatası, yanlış SDK sürümü,
  eski internal protokol ve farklı supplied options'ın çağrı öncesi reddi.
- Pozitif, negatif JSON/schema/TaskContract/citation/engine ve cutoff receipt'leri.
- Eksik/çelişkili usage, farklı instance/model config, kesilmiş terminal,
  tekrar invocation ve uydurma server/budget verified iddiasında unknown.
- Sahte public SDK isteği uçuşta iken gerçek test worker SIGKILL; yeni çağrı yok.
- Terminal witness sonrası SIGKILL; recovery başarılı karar uydurmaz.
- Kalıcı receipt sonrası SIGKILL ve iki tamamlanmış offline replay; yeni rezervasyon,
  evidence veya model çağrısı yok. Immutable policy/model-option değişikliği reddedilir.

Sahte SDK, public bridge'e tam CLI/stdio protokolüyle yüklenir; gerçek SDK/network
veya model değildir. Public test paketinin strace kaydında **0 connect** vardır.
Bu bulgular canlı public SDK kabulü olarak sunulmaz.

Sabit Python+CJS kaynakla tam Linux/offscreen paket:
**87 suite, 1388 test; 1386 passed, 0 failed, 2 skipped**.
Skip'ler önceki blocked Codex native-probe testleridir. Kaynaklar tam koşu
boyunca değişmedi. Mevcut legacy /2/recovery testleri de aynı tam pakette geçti.

## Tarihsel receipt koruması

Üç gerçek eski SQLite dosyası mode=ro açılarak yeni kanıt alanına kopyalandı:

- 1db1e8b8255a4b439b991949cc5e1480: Native negatif terminal, state=failed.
- a588813acd674922980eb6db3327335b: SDK 1024 başarılı receipt, state=completed.
- cad72b1b35c941ba8b4a69b7ee9f3635: SDK 128 başarılı receipt, state=completed.

Kopyalar üzerinde mevcut TaskStore.receipt ve usage_summary üç kez aynı
snapshot/usage/receipt'i döndürdü; tarihsel first.json ile eşittir. Strace
0 connect; orijinal SQLite hash'leri aynı. Bu, eski receipt'lerin çevrimdışı
okunması/doğrulanmasıdır. Yeni public SDK completed run veya değişmiş kaynakla
eski RunCoordinator code-pin'ini atlayan resume olarak sunulmaz. Yeni/legacy
mock run'ların gerçek coordinator completed replay testleri ayrıca geçmiştir.

1045 önceki source/rapor/kanıt dosyası kontrol edildi; yalnız iki izinli kaynak
dosyası değişti. Legacy internal bridge'in byte/hash'i aynı; geçmiş gözlem
manifestleri, receipt'ler ve sonuçlar değiştirilmedi veya public diye etiketlenmedi.

## Normal role-policy entegrasyonu için gerçek engeller

1. **Sunucu ayar attestation'ı ve cap nedeni:** Public API requested/supplied
   ayrımını taşır; independent applied-config veya budget_exhausted kanıtı
   sunmaz. Bu garantiyi isteyen özellik blocked kalmalıdır. Başarılı JSON,
   ayar uygulamasının veya zorunlu reasoning kesmesinin ispatı değildir.
2. **SDK sözleşmesinin kararlılığı:** Reasoning alanları experimental, kalıcı
   instance kimliği metadata'sı düşük seviyeli, rawTools public ama deprecated.
   Public yöntemler kullanılsa da runtime/version/capability pin'i, açık supported
   profile ve değişiklikte fail-closed davranış gereklidir. Plugin içindeki SDK
   kopyası da kalıcı ürün bağımlılığı yönetiminin yerine geçmez.
3. **Yeni public yolun canlı kabulü ve politika bağlama:** Bu tur inference yoktur.
   Önce ayrı izinli dar kabul gerekir; eski internal başarı public'e aktarılmaz.
   Ardından gerekirse mevcut role-policy/role adapter factory üzerinden explicit
   transport ve admission binding bağlanabilir. Genel selector veya ikinci router
   gerekmez; mevcut mekanizma genişletilmelidir. UI doğrulanmamış ayarı açmamalıdır.

Teknik öneri: internal KV interception'ı üretime taşımak yerine bu ACK'li public
sınırı temel al. Sağlanamayan ayar güvencesini metadata ile kapatma; özellikle
hard-cap telemetrisi yokken daha fazla yakın-sınır inference yapmak nedensel
kanıt üretmez. Mevcut Responses varsayılanı korunmalıdır. Sonraki dar canlı kabul
orta zorlukta, GPT-6.1 Sol / High ile yürütülebilir; normal role-policy bağlaması
ancak yukarıdaki engellerin açıkça çözülmesi veya yetkili kapsam kararıyla ele
alınmalıdır. Bu tur böyle bir entegrasyon/izin değişikliği yapılmadı.

LM Studio oturumu/ayarları, model yükleme durumu, turnuva, REHKC 0.4.0, OAuth,
VM'ler ve Procmon değiştirilmedi. Commit/push yapılmadı.
