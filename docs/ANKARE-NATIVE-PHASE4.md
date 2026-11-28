# AnkaRe — Native Reasoning Phase 4

2026-11-19; feat/local-orchestration-core, HEAD 4a328ed. Commit/push yok.
Kanıt kökü: work/ankare-native-phase4-20261119/.
İndeks: ANKARE-NATIVE-PHASE4-EVIDENCE.json.

## Kapsam ve rol sözleşmesi

Bu deney, Analysis (backend rol adı analyst) / on ve Critic / on için ayrı
karar kabulü olarak tasarlandı. Tam ajan zinciri veya yeni native analiz
değildir. İlk gerçek provider/protokol/karar kabul hatası sonraki rolü engeller.
Her case tek inference, toplam en fazla iki; cloud/native dispatch/model
yönetimi/repair/retry/fallback sıfırdır.

Yeni tests/native_phase4_prompt.py, önceki başarılı Planner deneyinin aynı
OUTPUT_CONTRACT, AUTHORITATIVE_SCHEMA ve trusted_task/untrusted_evidence
ayrımını miras alır. HTTP, SSE, whole-message JSON ve receipt kodu değişmez.
Yeni tests/native_phase4_live.py mevcut RunCoordinator/MeteredAdapter ve
EvidenceStore üzerinde ayrı immutable case'leri çalıştırır. Üretim app
adapterleri veya factory/panel değiştirilmedi.

Analysis talimatı mevcut LlmAnalysis döngüsündeki gerçek analyst talimatıdır:
son Planner kararını değerlendir, şimdi uygun eylem önerilerini seç, ortak
kanıtlara ve zorunlu referanslara dayan. Buna anlamlı girdi sağlamak için
başarılı gerçek Planner run 7d8fe23d79bf4c7eab7b160a25cd372f içindeki #9
receipt sonucu salt okunur doğrulandı ve üçüncü kaynak özeti olarak eklendi.
Bu bir model tarafından uydurulmuş Planner konuşması değildir.

Critic talimatı mevcut critic review talimatıdır: doğrudan gözlemlere ve
hedefe göre bağımsız eleştiri; desteklenmeyen çıkarımları reddet; eksikse
insufficient ve alternatif öner; tam eşdeğerlik iddia etme. Üretimdeki sonlu
critic_scope açıklaması korunur. Critic'in bu ayrı kabulü, yeni Analysis
run'ının çıktısını değerlendirdiği bir ordered-review workflow olarak sunulmaz.
Aynı önceki kanıtlar kullanılır; model ailesi bağımsızlığı iddia edilmez.

Generation schema doğrudan **decision_schema()** çıktısıdır; Planner deneyinin
özgün şemasıyla aynıdır. SHA256:
aa864556c13dd06a0c963f5ecfb4314d629472eba72b3061c17dff3869b06105.
Actions maxItems=2, optional claims ve evidence alanları değiştirilmedi;
expected_return=19 enum'u, forced-empty action veya zorunlu claim eklenmedi.
Runtime kabul mevcut constrain_citations, validate_decision ve TaskContract
ile yapılır. Geçerli action önerileri yürütülmez; authority yalnız inference.

TaskContract: transform(4), Ghidra zorunlu, alternatif yok. Kaynak hedef SHA256:
681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a.
Önceki Ghidra #47 ve bağımsız ELF/objdump #71 kaynak run/ref/hash ile korunur.
Yeni objdump/Ghidra/ELF yürütmesi yapılmaz. Sonlu karar yeterliliği genel
program ispatından ayrıdır: goal_verified=false korunur.

Role-specific adapter identity, decision_role + prompt_protocol, reasoning=on,
model/instance/config ve capability hash'ini mevcut immutable run config'e
bağlar. Yeni prompt kimliği ankare.native-phase4-prompt/1'dir. Kimlik hash'i,
tam request/schema/prompt ve gerçek sonuçlar evidence manifestinde bulunur.
Eski prompt protokolü veya run'lar yeniden yorumlanmadı.

## Modelsiz doğrulama

Başlangıç 28 Native + 9 role testi: **37 passed**. Yeni
tests/test_native_phase4.py: **9 passed**. Kapsam: gerçek rol talimatları,
veri ayrımı, aynı tam schema, Native serialization, tek OUTPUT_CONTRACT,
rol kimliği pin'i, JSON/prose/fence reddi, scope/engine/citation admission,
geçerli action'ın forced-empty yapılmaması, finite Critic scope ve ilk
başarısızlık sonrasında sonraki role geçmeme.

Mevcut negatif receipt ve unknown/in-flight scripted recovery testleri de
tam pakette korunur; bunlar yeni gerçek model in-flight kesintisi olarak
sunulmaz. Son sabit kaynakla tam Linux/offscreen regresyon:
**82 suite, 1276 test; 1274 passed, 0 failed, 2 skipped**. Skip'ler önceki
blocked Codex native-probe opt-in testleridir. Kaynak pin'i koşu boyunca aynı.

## Gerçek kabul: ilk rolde durduruldu

| Rol | Parametre/terminal | JSON ve tam karar kabulü | Resume |
| --- | --- | --- | --- |
| Analysis/on | HTTP 200, doğru gemma4-12b instance, chat.end | Reddedildi: hiç message item yok; yalnız reasoning | Completed resume yok; bir blocked-resume kontrolü geçti |
| Critic/on | Çağrılmadı | İlk hata sonrası atlandı | Çalıştırılmadı |

Gerçek toplam **1 yerel inference**, cloud/native analiz/model yönetimi/
retry/repair/fallback **0**. Başarılı yeni rol run'ı oluşmadı; başarılı gerçek
completed resume sayısı **0**. Önceki Planner veya Native deneylerinin
başarıları bu kapsama taşınmadı.

Analysis RUN_ID: **75d3ed31b5d4478a838c9b1d8367be49**.
Inference request kimliği:
b837fffb5f33e6ffe6a21ba63d3a622d83e30ae564cd89be023640ec5fc01c70.
Request SHA256:
2df51130391d30755bc430b59857c3387596088e3f2d577239d4eb26e12f8635.
Reasoning=on, store=false, integrations=[]; response instance=gemma4-12b.
Model Q4_K_M, loaded context=47360; istemci context bütçesi=16384.
Capability SHA256 önceki kabul ile aynıdır:
6cfa3034ad2fcfad84dacddb91dc4f7a22ca6ce79b21fb535fa4ca19bc4c3b33.

Terminal tek reasoning item (15009 karakter) döndürdü; **message item yoktu**.
Parser doğru biçimde ProviderRejected: Exactly one whole JSON message required
üretti. Bu sefer Markdown sorunu değil, nihai kararın hiç oluşmaması söz konusu.
Authoritative JSON/schema, TaskContract ve karar admission başarısı iddia edilemez;
bu aşamalara ulaşılamadı. Reasoning içinden JSON çıkarılmadı.

Raw chat.end stats: **1755 input + 4096 total_output = 5851 total token**;
reasoning_output_tokens=**4093**. Reasoning alt kümesi tekrar output veya total
üzerine eklenmedi. Total output, istekteki max_output_tokens=4096 sınırına
ulaşmıştır; gözlem reasoning'in çıktı bütçesini tüketmesiyle uyumludur. Native
terminal ayrıca bir finish_reason sağlamadığından provider'ın kesin durdurma
nedenini başka bir alanla doğruladığımız iddia edilmez. Bütçe otomatik artırılmadı.

Önemli kayıt sınırlaması: adapter, message kontrolünde durduğu için usage'ı
normalleştirilmiş **kabul edilmiş inference receipt'ine** yazmadı. Gerçek raw
SSE ve istatistikler response.sse içinde; yukarıdaki sayıların read-only tanı
çıkarımı live-proof.json içinde, accepted receipt gibi etiketlenmeden saklandı.
Bu gözlenebilirlik eksiği açık bırakıldı; eski sonucu başarılı göstermek için
kayıtlar değiştirilmedi.

Kalıcı task unknown, genel run approval_required, attempt=1, receipt=null'dır.
Mevcut ProviderRejected/RecoveryRequired yolu konservatif reconciliation
gerektirir. Raw terminalin geldiği biliniyor; fakat **kabul edilmiş işlem sonucu
yoktur**. Run ne completed ne sufficient yapıldı. Evidence #1/#2/#3 kaynak
özetleri, #4–#6 provider event'leri, #7 model_provider_stop, #8 red kaydıdır.
Model çağrısı rezervasyonu=1, token rezervasyonu=20480 değişmedi; rezervasyon
5851 provider kullanım ölçümüyle karıştırılmadı.

Aynı RUN_ID için bir açık resume admission kontrolü yapıldı: Failed/unresolved
native case is not automatically retried hatası **HTTP'den önce** döndü.
Strace 0 connect gösterdi; yeni inference/duplicate evidence oluşmadı. Bu,
**blocked resume** kanıtıdır, completed-resume başarısı değildir. SQLite
integrity_check=ok. Critic dizini/run'ı oluşturulmadı. Model/config ve server
artifact hash'leri son salt okunur GET/kontrol sonrasında aynı kaldı.

## Üretim sınırı

Mevcut Responses varsayılanı korunur. Önceki kabulün kapsamı geçerlidir;
Gemma Responses effort/off/on eşlemesi bu Native deneyden çıkarılmaz.
Native'de açık reasoning parametresi ile karar biçimi ayrı yeteneklerdir:
provider tarafından zorlanan JSON Schema veya submit_decision yoktur.
OUTPUT_CONTRACT bir prompt talimatıdır, constrained generation garantisi
değildir. Her yanıt yerel tam doğrulamadan geçmek zorundadır.

Panel bağlantısından önce gerekenler: transport/model/sürüm/rol/schema bazlı
doğrulanmış capability admission, sürümlü rol politikasında açık transport ve
reasoning pin'i, role-sensitive adapter paylaşımı, bütün normal worker
yollarında negatif/unknown receipt tekrarını engelleyen entegrasyon kabulü.
Native'nin format güvenilirliğini daha geniş görevlerde kanıtlamadan genel
üretim desteği ilan edilmemelidir. Bağımsız genel semantik doğruluk veya
uzun otonom replanning zinciri bu ayrı karar kabulünden çıkarılamaz.
Thinking kutuları ve normal karma ajan zinciri bu tur etkinleştirilmedi.

Bu sonuçlara göre Native/on'u panelde genel destek olarak açmak erken olur:
Planner/off prompt başarısı, daha uzun Analysis/on kararının çıktı üreteceğini
garanti etmedi. Öncelikle reddedilmiş fakat gerçek terminali bulunan yanıtlarda
usage ve doğrulanmış negatif/incomplete outcome'un mevcut ledger'da kaybolmadan
saklanması tasarlanmalı; **tekrar gönderimi açmadan** unknown ile bilinen
geçersiz terminal ayrılmalıdır. Sonra reasoning'in karar için gereken çıktı
bütçesini tüketmesi için desteklenen sınırların/API olanaklarının araştırılması
gerekir; sırf testi geçirmek için üst sınırı artırmak veya yeni parametre
uydurmak çözüm değildir. Bu ayrı dar çalışma orta-yüksek zorluktadır;
GPT-6.1 Sol / High uygundur. Bu tur uygulanmadı ve yeni inference başlatılmadı.

Korumaların hash kanıtları preservation.json ve manifesttedir. Eski başarılı
ve başarısız run'lar, turnuva, kurulu 0.4.0, OAuth, LM Studio ayarları, VM'ler
ve Procmon değiştirilmez. Yalnız yeni deney/test/rapor dosyaları eklenir.
