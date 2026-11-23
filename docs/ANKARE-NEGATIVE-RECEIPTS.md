# AnkaRe — sürümlü negatif inference receipt ve usage

2026-11-19; feat/local-orchestration-core, HEAD 4a328ed.
Commit/push yok. **Gerçek model sağlayıcısına HTTP/inference ve model yönetimi: 0.**
Yerel scripted/mock HTTP ve IPC testleri gerçek model çağrısı değildir.
Kanıt kökü: work/ankare-negative-receipts-20261119/.
İndeks: ANKARE-NEGATIVE-RECEIPTS-EVIDENCE.json.

## Kök neden

Native /1 parser'ı message cardinality kontrolünü stats doğrulaması ve provenance
yazımından önce yapıyordu. Sadece reasoning içeren terminal ProviderRejected
üretiyordu. Bu sınıf RecoveryRequired'dan türediği için MeteredAdapter sonuç
receipt'i oluşturmadan hatayı yayıyor; RunCoordinator/TaskStore.fail compute
işlemini unknown, run'ı approval_required bırakıyordu. Çitli JSON ise farklı
ModelOutputError yolundan format receipt'i alabiliyordu. Admission çoğu çağrıda
metered model yanıtı döndükten sonra yapıldığından provider kabulü ile görev
kararı kabulü aynı atomik negatif sonuçta buluşmuyordu.

Gerçek geçmiş run **75d3ed31b5d4478a838c9b1d8367be49** için 1755 input,
4096 output, 4093 reasoning gözlemi tarihsel kanıt olarak korunur. Bu run'ın
unknown task/approval_required durumu, receipt veya evidence kayıtları
yeniden yorumlanmadı; o RUN_ID ile yeni inference veya resume yapılmadı.

## Yeni /2 sözleşmesi

Mevcut Native adapter `receipt_version=2` seçildiğinde identity
rea.native-reasoning-experiment/2 ve receipt_schema=rea.inference-outcome/2
üretir. Varsayılan **/1** korunur; eski factory, wire parametreleri ve anahtarlar
sessizce yükseltilmez. Yeni routing.inference.v2 operasyonu yalnız
register_routing_operations(registry, receipt_version=2) ile eklenir; otorite
bu operation'ı açıkça kapsamalıdır. Mevcut default kayıt manifestine yeni yetki
eklenmez. Request anahtarı model identity + admission identity + messages +
schema + child scope ile ayrılır. Eski routing-call receipt anahtarları aynı.

Akış mevcut RunCoordinator, TaskStore, EvidenceStore ve MeteredAdapter üzerindedir:

1. SSE bitişi, start/end instance eşleşmesi, stateless sözleşme, izinli output
   türleri, delta tutarlılığı ve usage doğrulanır. Usage eksik/çelişkili, model
   yanlış veya terminal eksikse doğrulanmış terminal tanığı oluşturulmaz.
2. Message sayısı, JSON ve karar şeması kabulünden **önce**, doğrulanmış terminal
   için inference_terminal_v2 evidence + config/target/checksum bağlı checkpoint
   tek RunCoordinator.once transaction'ında kaydedilir. Model, request SHA256,
   terminal SHA256, raw stats, normalize usage ve provenance korunur.
3. Whole-message JSON ve authoritative schema aynen doğrulanır. İstenirse mevcut
   pure/deterministic admission validator'ı metered sınır içinde çağrılır.
   Bunun kimliği açık admission_identity ile request'e pin'lenmelidir; örneğin
   role, TaskContract hash'i, required refs ve izinli action politikası.
4. Karar kabulü ile bilinen negatif sonuç ayrı status/ok/decision_accepted
   alanlarına sahip outcome evidence + checkpoint transaction'ında saklanır.
   TaskStore.finish mevcut atomik operation receipt'ini oluşturur.
5. Tamamlanan negatif operation muhasebe açısından kapanmıştır; **run başarılı
   değildir**. Coordinator /2 negatif receipt varsa completed=True isteğinde
   dahi run'ı failed kapatır. Bütün task'ları kapanmış böyle bir run, yeni iş
   başlatamayan salt okunur receipt replay'i yapar; yeni active/model/token
   rezervasyonu da oluşturmaz. /1 sonuçlarına bu yorum uygulanmaz.

Negatif sonuç NegativeInference (RecoveryRequired) olarak döner; format repair
veya provider fallback sinyali değildir. Eski ModelOutputError ve Responses
yollarına repair/retry yetkisi eklenmedi. Bilinen negatif; sufficient veya
goal_verified=true'ya çevrilmez. Yeni output hiçbir biçimde temizlenmez.

## Durum karşılaştırması

| Olay | /2 outcome ve receipt | Task / genel run | Gerçek usage | Replay |
| --- | --- | --- | --- | --- |
| Doğrulanmış terminal, karar kabulü | decision_accepted, ok=true | completed / completed (caller tamamladıysa) | Tek terminal tanığı | Aynı cevap; yeni HTTP/rezervasyon yok |
| Doğrulanmış terminal, message yok veya JSON/schema/admission reddi | terminal_rejected, ok=false, decision_accepted=false | completed / failed | Karardan bağımsız, gerçek provider stats saklı | Aynı negatif sonuç; yeni HTTP/rezervasyon/evidence yok |
| Terminal kayıp veya usage/kimlik doğrulanamıyor | Kabul edilmiş outcome/receipt yok | unknown → approval_required / approval_required | Bilinmiyor, sıfır kullanım varsayılmaz | Reconciliation gerekir; yeni inference yok |
| Kesin POST öncesi connect hatası | not_sent, ok=false; terminal=null | completed / failed | Doğrulanmış inference yok | Aynı not_sent; yeni HTTP yok |

Schema-only çağrı decision acceptance scope=schema_only olarak etiketlenir;
bu TaskContract veya genel hedef ispatı değildir. Admission verilmiş çağrı
scope=caller_admission taşır. Admission callback'i trusted, deterministik ve
I/O'suz olmalıdır; bu model tarafından sağlanan kod veya genel Python aracı
değildir. ValueError/DecisionRejected ve ContractViolation bilinen red'dir;
iptal, sahiplik kaybı, identity değişikliği gibi RecoveryRequired durumları bu
sınıfa topluca dönüştürülmez.

## Muhasebe

Token/call rezervasyonu mevcut journal counters'ta muhafazakâr üst sınır olarak
kalır. V2 usage_summary(journal, run) doğrulanmış **benzersiz request** terminal
checkpoint'lerini okur; aynı usage'ın outcome ve operation receipt kopyalarını
tekrar toplamaz. Input/output/total ve reasoning alt kümesi ayrı gösterilir.
Reasoning output'a ikinci kez eklenmez. Kaydı bulunmayan kullanım unknown
listesinde açıkça belirtilir; actual_usage alanı yalnız doğrulanmış alt toplamdır,
unknown çağrının faturasının sıfır olduğu anlamına gelmez. Not-sent istekleri
ayrıca listelenir. Belirsiz/kesin red için rezervasyon iadesi yapılmaz.

Fixture örneği: gerçek bildirilen **10 input + 8 output = 18 total**, reasoning
**5**. Muhafazakâr rezervasyon **20480 token / 1 model_calls** olarak ayrı kalır.
Negatif receipt'in iki replay'i bunların hiçbirini yeniden saymaz. Kesin
not_sent'te POST=0 olsa da rezervasyon=1'dir; bu gerçek inference sayısı değildir.
Unknown recovery için yeni coordinator penceresinin süre bütçesi ayrılabilir;
bu model/token yeniden rezervasyonu veya inference değildir. Tamamen settled
negatif replay'de yeni pencere bütçesi dahi ayrılmaz.

## Atomiklik ve kesinti

Terminal ve outcome evidence/checkpoint çifti ayrı ayrı atomiktir; ağ çağrısı
DB transaction'ı içinde yapılmaz. Operation completion/receipt mevcut
TaskStore.finish transaction'ında atomiktir. Recovery yalnız aynı immutable
run/request/model/admission binding ve checksum doğrulanmış checkpoint'e güvenir.

- Terminal tanığından önce kesinti: unknown; kör retry yoktur.
- Terminal tanığı yazılmış, karar/outcome henüz yazılmamışsa: provider kullanımı
  korunur, terminal_not_accepted/interrupted_before_decision_acceptance ile
  negatif settlement yapılır. Potansiyel olarak geçerli JSON otomatik başarılı
  sayılmaz; model tekrar çağrılmaz ve admission'ın çalıştığı varsayılmaz.
- Outcome yazılmış, operation receipt henüz yoksa: mevcut recovery aynı outcome'u
  reconcile eder. Ok=true ancak admission outcome'u gerçekten kalıcıysa korunur.
- Operation receipt yazılmışsa: doğrudan replay; yeni inference/admission yoktur.

İlk iki durumda kaynak attempt'in interrupted/unknown geçmişi korunabilir;
append edilen reconciliation olayı ve operation receipt son task durumunu
açıklar. Eski attempt geçmişi silinmez. Bu conservative yaklaşım kesinti
anında potansiyel geçerli kararı otomatik kabul etmek yerine durdurabilir.

## Testler ve ilk hatalar

Başlangıç Native + capability: **28 + 25 = 53 passed**.
Yeni tests/test_negative_receipts.py: **24 modelsiz test**. Terminal/message
eksikliği, çitli JSON, schema/admission/ContractViolation reddi, eksik/çelişkili
usage ve yanlış instance, in-flight unknown, not_sent, version/identity pin'i,
has_response, ayrı/deduplicated usage ve negatif replay doğrulanır.

Gerçek SIGKILL **yalnız fixture worker** üzerinde uygulanır; provider yanıtları
scripted'dır. In-flight, terminal tanığı sonrası, negatif/pozitif outcome sonrası
ve negatif/pozitif operation receipt sonrası sınırları kapsar. Terminal/outcome
checkpoint transaction'ları ve operation receipt transaction'ı için inject edilen
hatalarda yarım evidence/receipt kalmaması ve recovery sınanır. Bunlar gerçek
LM Studio kesinti testleri değildir. Fixture karşılaştırmaları
fixture-proof-corrected.json içindedir; her fixture iki replay'de POST=0 üretir.

İlk unit koşuları geçti. Sonrasında import temizliği sırasında kullanılan time
import'u yanlışlıkla kaldırıldı; ek fixture kanıt üretimi NameError'ı yakaladı.
Import düzeltildi, başarısız fixtures/ ve fixture-proof.json silinmedi veya
başarılıya dönüştürülmedi. Ara geniş koşuda source pin değiştiği için nihai
kanıt sayılmadı. Son sabit-source koşu verified-regression/summary.json'dadır.
Nihai sonuç: **83 suite, 1300 test; 1298 passed, 0 failed, 2 skipped**.
Skip'ler önceki blocked Codex native-probe opt-in testleridir. Bütün bu
koşular scripted/model kullanmayan testlerdir; canlı inference başarısı değildir.

## Dosyalar ve kullanım

- app/rea_native_reasoning_experiment.py: opt-in /2 terminal-first doğrulama,
  usage tanığı ve bilinen negatif exception; /1 default ve wire aynı.
- app/rea_inference_receipts.py (yeni): versioned outcome, recovery, tekil usage
  summary; mevcut coordinator/checkpoint/operation altyapısını kullanır.
- app/rea_quality_routing.py: opt-in registry/MeteredAdapter dalı; /1 yol aynı.
- app/rea_run_coordinator.py: yalnız /2 negatif settlement'ın run başarısına
  dönüşmesini ve settled replay'in yeni rezervasyon oluşturmasını engeller.
- tests/test_negative_receipts.py ve bu rapor/manifest.

Yeni bir yetkili koşuda: NativeReasoningExperiment(..., receipt_version=2),
register_routing_operations(..., receipt_version=2), authority içinde açık
routing.inference.v2 izni, ardından MeteredAdapter.complete(...,
admission=existing_validator, admission_identity=immutable_validation_contract).
Eski run aynı ID ile /2'ye geçirilmez. UI veya normal role factory bu tur
değiştirilmedi; schema-only kabulü tam görev kabulü olarak sunan otomatik
bağlantı yapılmadı. Yeni scheduler, evidence store veya DB migration yoktur;
TaskStore kaynak kodu değiştirilmedi.

## Teknik değerlendirme

Bu düzeltme reasoning'in 4096-token bütçesini tüketmesini veya Native'in grammar
eksikliğini çözmez; o durumların muhasebesini güvenilir kılar. Üretime geçmeden
önce role factory/worker entegrasyonunda /2 ve doğru admission_identity açıkça
seçilmelidir. Callback I/O'suzluk şartı, unknown alt toplamlarının toplam maliyet
gibi gösterilmemesi ve terminal_not_accepted durumunun kullanıcıya açık anlatımı
önemli risklerdir. Canlı kabul bu tur yapılmadığı için modeller üzerinde /2
inference doğrulandı denmez.

Daha büyük alternatif, metering rezervasyonlarını provider usage ile otomatik
mahsuplaştırmaktır. Provider bildirimlerinin bağımsız doğrulanmaması ve belirsiz
istekler nedeniyle bu tur yapılmadı; rezervasyonu ve gözlenen usage'ı ayrı
tutmak daha doğru. Desteklenen reasoning bütçesi/constrained-output araştırması
ayrı görev olmalı; otomatik bütçe artırımı veya tekrar gönderim eklenmedi.

Koruma: önceki 493 workspace dosyasından yalnız bu görev kapsamındaki üç app
dosyası değişti; diğer önceki dosyalar aynı. Tarihsel Phase4'ün 107, Planner'ın
112, önceki başarısız role kabulünün 189, Responses'ın 282 ve GUI kabulünün 26
artefaktı ile 2310 tarihsel kayıt hash'i aynı. TaskStore, OAuth/Responses adapter
kaynakları ve önceki veritabanları değiştirilmedi. Turnuva, kurulu 0.4.0,
VM'ler, Procmon ve LM Studio ayarları/model durumu üzerinde işlem yoktur.
