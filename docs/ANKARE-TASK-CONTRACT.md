# AnkaRe — Yapısal görev kapsamı ve motor zorunluluğu

18 Kasım 2026. Dal `feat/local-orchestration-core`, başlangıç HEAD `4a328ed`.
Mevcut çalışma ağacına ekleme; commit/push yok. Önceki audit düzeltmesi,
979 baseline testi ve tarihsel başarısız koşular korunur.

## Kök neden

Önceden şema/authority kontrolü işlemin teknik olarak izinli olup olmadığını
denetliyor, fakat talep edilen fonksiyon/girdi/motoru ayrı bir intent sözleşmesi
olarak zorlamıyordu. Başka girdide doğru hesaplanan sonuç ancak son puanlamada
yanlış kapsam olarak fark ediliyordu. Ghidra isteği doğal dilde kaldığından
globally izinli `radare_decompile` işlemine dönüşebiliyordu.

## Tek sözleşme, mevcut yürütme sınırları

Yeni `rea_task_contract.TaskContract` değiştirilemez, canonical JSON tabanlı
operatör sözleşmesidir. Hedef SHA256, tam fonksiyon/girdi çiftleri, zorunlu
motor ve açıkça izinli alternatifleri taşır. Sabit fonksiyon isimleri veya
önceden bilinen beklenen dönüş değeri içermez. Çoklu fonksiyonlarda girdiler
fonksiyonlarına bağlıdır; iki listenin çapraz çarpımı olarak kabul edilmez.

- `configuration_for` sözleşmeyi mevcut RunCoordinator configuration'ına
  dahil eder. Mevcut config/code/authority pin'i hedef veya sözleşmesi değişen
  resume'u reddeder. Çalışma sırasında sözleşme nesnesinin değiştirilmesi de
  mevcut `master.check()` sınırında durur.
- Sözleşme operatör evidence kaydı olarak yayımlanır; karar, native sonuç ve
  nihai coverage bu kayda/hash'e bağlanır. Native binding gerçek operation
  identity, hedef, eylem, gerçek motor ve alternatif kullanımı bilgisini taşır.
- Aynı sözleşmenin üretim JSON Schema projeksiyonu exact procedure/arguments
  çiftlerini sınırlar. Var olan daha dar şemayı genişletmez. Üretim kısıtı
  sonradan yapılan runtime denetiminin yerine geçmez.
- `validate_decision` mevcut şema, güvenlik ve causal-reference kontrolünden
  sonra aynı sözleşmeyi uygular. Geçersiz **bütün** karar reddedilir; geçerli
  görünen ilk eylem dahi kısmen yürütülmez. Model cevabı yeniden yazılmaz.
- `tool_task`, RunCoordinator operation specification/admission,
  `AgentTools.execute` ve bağımsız `core.claim_verify` girişleri **aynı**
  TaskContract yöntemlerini kullanır. Model doğrulamasını atlayan bir çağrı da
  yanlış native işlem veya decoder çalıştıramaz. Authority daralır; yeni
  operasyon, makine, shell veya yetki verilmez.
- Sonuçtaki dış engine etiketiyle nested provider/engine, subject digest,
  bilinen provenance hedefi veya procedure parametresi çelişiyorsa geçerli
  gözlem olarak yayımlanmaz. Ghidra MCP zaten seçili hedef lease'i, hash
  denetimi ve `provider_id=ghidra` kullanır; cache fallback kapalı kalır.
- Planner/Analysis model geçişindeki alt görevler ve Critic/quality review
  yolları aynı sözleşmeyi devralır. anyOf claim şemalarında kanıt ID remap'i
  ortak `constrain_citations` projeksiyonundan geçer.

Yeni scheduler, evidence store, TaskStore tablosu veya paralel orchestration
çekirdeği eklenmedi. Mevcut task receipt, lease/fencing, bütçe ve checkpoint
mekanizmaları kullanılır. Model indirme/yükleme veya OAuth transport değişimi yok.

## Repair, hata ve coverage

Bilinen izinli işlemde semantik fonksiyon/girdi veya motor şartına aykırılık
mevcut mantıksal kararın **tek** repair hakkını kullanabilir. Düzeltme yeni
model cevabıdır; yanlış girdi veya kanıt referansı sistem tarafından sessizce
değiştirilmez. Güvensiz/yetkisiz işlem, hedef/model kimliği değişimi, iptal ve
sözleşme değiştirme girişimi mevcut sert reddetme kurallarını korur.

Repair model çağrısı/token/süre bütçesini tüketir; bütçe yoksa durur. İkinci
geçersiz cevap yeni repair döngüsü açmaz. İlk cevap, red nedeni ve nihai repair
sonucu mevcut kalıcı evidence/checkpoint kayıtlarında kalır.

Scope coverage, gerçekten yayımlanmış hedefe bağlı native gözlemler ve aynı
sözleşme altında kabul edilmiş kararların bağımsız `verified` claim
verdict'lerinden üretilir. Proof yapıları mevcut `facts_from` denetiminden de
geçer. Başka girdideki doğru sonuç, yalnız başlık/envanter gözlemi, refuted
iddia veya modelin “sufficient” demesi zorunlu şartları karşılamaz.

Eksik şart varsa `effective_critic_assessment=insufficient`; `partial` ve
`goal_verified=false` korunur. Modelin asıl Critic kararı değiştirilmez. Finite
`coverage.satisfied=true` dahi genel amaç/algoritma eşdeğerliği kanıtı değildir.
Ara tur coverage checkpoint'i de sabitlenir; resume gelecekteki kanıtları
önceki kontrol noktasına taşıyarak farklı karar yolu açmaz.

Zorunlu Ghidra yoksa radare2/RetDec/Ghidra/IDA için mevcut dinamik seçim devam
eder. Zorunlu Ghidra varsa başka decompiler/disassembler onu ikame edemez.
`headers`, `strings`, `functions`, `ida_functions` envanter işlemleri izinlidir,
fakat gerekli Ghidra decompilation kanıtı yerine sayılamaz. Örneğin radare2 ile
fonksiyon keşfi, radare2 pseudocode'unu Ghidra sonucu sayma izni vermez.

`alternative_engines` boşsa ikame yasaktır. Doluysa yalnız operatörün açıkça
yazdığı alternatifler yetkilidir; alternatif kullanıldığı sonuç binding'inde
belirtilir. Bu listenin semantiği açık izinli ikamedir, primary motorun önce
mutlaka denenmesi gerektiği şeklinde ayrı bir sıra politikası değildir.

## Kullanım

Tek fonksiyon için mevcut CLI'ye eklenebilen alanlar:

```sh
python app/rea_goal_analysis.py /tam/yol/hedef.elf \
  --state /yeni/izole/gorev/state.sqlite --engine /tam/yol/rea-engine \
  --goal 'İstenen fonksiyonun statik davranışını açıkla' \
  --provider lmstudio --base http://127.0.0.1:1234 --model gemma4-12b \
  --require-engine ghidra --procedure checksum --arguments '[3]' --durable
```

Hedef SHA256 bu bayraklarla gerçek dosyadan hesaplanır. Aynı parametreler ve
`--resume RUN_ID` ile devam edilir. `--allow-engine radare2` ancak açık izinli
alternatif isteniyorsa eklenir. Motor belirtilmezse Ghidra varsayılmaz.

Birden fazla fonksiyon/girdi için `--task-contract /tam/yol/contract.json`:

```json
{
  "schema": "rea.analysis-task-contract/1",
  "target_sha256": "HEDEFIN_64_KARAKTERLIK_KUCUK_HARF_SHA256_DEGERI",
  "functions": [
    {"procedure": "classify", "arguments": [2]},
    {"procedure": "checksum", "arguments": [3]}
  ],
  "required_engine": "ghidra",
  "alternative_engines": []
}
```

Dosya ile kısa scope bayrakları aynı çağrıda birleştirilmez. API'de
`TaskContract.create(...)`, `configuration_for(..., task_contract=document)`
ve `LlmAnalysis(..., task_contract=document)` kullanılabilir. Durable
coordinator oluşturulduktan sonra sözleşme ekleme/değiştirme reddedilir.

Geliştirme amaç ekranındaki **Zorunlu görev şartları (JSON)** alanı bu dosyayı
seçer. Yeni görevin özel dizinine bir kopya ve hash kaydedilir; orijinal dosya
sonradan değiştirilse bile pin değişmez. Özel kopya/record/config uyuşmazsa
worker başlamadan resume reddedilir. Alanlar görev başladıktan sonra kilitlidir.
Eski sözleşmesiz kayıtlar salt okunur açılabilir.

**Zorunlu koşullar yapılandırılmış alanlarla belirtilir.** Serbest amaç
metninden bir model/regex ile yetki çıkarılmaz. Bu mekanizma doğal dil niyet
çözümleyicisi değildir; yalnız amaç metnine yazılan bir tercihin zorunlu
sözleşme haline kendiliğinden getirildiği iddia edilmez.

## Model kullanmayan doğrulama

- Önce önceki kaynakla **979/979** baseline geçti.
- İlk geniş geçiş: **1029/1029**.
- Son JSON Schema/router kaynaklarıyla **1032 başarılı, 0 başarısız,
  0 skipped**: 43 scope/admission, 4 SIGKILL/recovery ve 6 offscreen GUI testi
  dahil. Önceki 979 testin tamamı korunur.
- Sonradan test sürücüsünün readonly pending/foreign-run/timeout ve yüklü
  olmayan Gemma davranışı için ayrıca **4/4** model kullanmayan test geçti.
  Bu dört test 1032'lik tam paket sayısına dahil değildir.
- Yanlış `classify(4)`/`checksum(1)`, yanlış fonksiyon, yanlış motor ve manuel
  admission bypass testlerinde çağrı sayaçları native/decoder çalışmadığını
  doğrular. Doğru cevap başka kapsamdan taşınmaz.
- Gerçek süreç SIGKILL testlerinde tamamlanmış repair, işlem ve ELF/objdump
  kanıtı aynı RUN_ID ile iki resume boyunca tekrarlanmaz. Buradaki model ve
  Ghidra yanıtları **scripted**; gerçek ELF decoder ve SQLite kullanılır.
- Yarım native işlem sonucu belirsizse ikinci native dispatch yoktur;
  `approval_required` kalır. Tekrarlanan açık resume, scheduler hata/plan
  tanı kayıtları ekleyebilir; yeni gözlem, proof veya native attempt eklemez.
- Kayıp repair cevabı ikinci kez gönderilmez; `unknown` sonucu korunur.
- GUI doğrulaması **offscreen**'dir; bu görevde gerçek KDE tıklama testi yoktur.

İlk denemelerde yeni test fixture'ında eksik header/causal refs ve bir yanlış
test varsayımı, coverage'ın EvidenceStore.read satır biçimiyle uyuşmaması ve
yeni bir testte değişken kapsam hatası görüldü. Loglar saklandı. Gerçek eski
başarısız sonuçlar veya önceki test beklentileri değiştirilmedi. Sandbox içi
tek yerel socket testi izin hatası, geniş pakette gerekli yerel IPC erişimiyle
ayrı doğrulandı; kaynak regresyonu olarak gizlenmedi.

## Canlı doğrulama ve kalan sınırlar

Canlı kayıtlar, son durum ve kanıt ID'leri companion
`ANKARE-TASK-CONTRACT-EVIDENCE.json` manifestindedir. Kanıt kökü
`work/ankare-task-contract-20261118/`; eski turnuva veya işlev klasörüne yeni
sonuç eklenmez.

İlk canlı koşu `db090a57af97404fa3cedaf559a03771` başarısız/partial korunur:
izole süreçte `GHIDRA_INSTALL_DIR` eksikti; gerçek Ghidra analizi başarılı
olmadı. `provider_unavailable` kaydedildi, başka decompiler ikame edilmedi.
Fonksiyon envanter çağrısı radare2/rabin2 kullanmıştır; bu Ghidra kanıtı sayılmaz.
Gemma'nın scope/alias ve kanıt referansı hataları da kalıcı kayıttadır. Bu
koşuya başarısızlığı gizlemek için resume, puan değişimi veya veri temizliği
uygulanmadı. Sonraki yeni koşu yalnız test alt sürecine mevcut Ghidra yolunu
verir; sistem veya 0.4.0 ayar dosyası değiştirilmez.

Son yapılandırılmış canlı RUN_ID: **b2056a49ee9748569ee167bb8e39e7d1**.
Hedef SHA256:
`681540b144ed58855313cc40a328fd96e7611861f1f7abb53ef09f905bc4f76a`.
Sözleşme SHA256:
`40013cd77137ae1944cde37d87b0919e2092a04e99ae69d71c8943371e4e5d31`.

- Mevcut **gemma4-12b**, LM Studio `/v1/chat/completions`, yüklü config
  **47104 context / parallel 1** değişmedi. İstemci giriş bütçesi 16384'tür;
  sunucu bağlam ayarı değiştirilmedi. Başka modele inference, model yükleme/
  boşaltma veya turnuva işlemi yok.
- Planner kararları **#25, #79**, Analysis **#28, #82**, Critic
  **#49, #73, #109**. İlk turdaki **#33** fonksiyon envanteri gerekli motor
  kanıtı sayılmadı. Planner'ın gerçek ikinci tur strateji değişimi **#84**,
  `ghidra_decompile/checksum` görevini önerip yürüttü.
- Gerçek Ghidra **12.1.4** sonucu **#88**. Nested provider kimliği `ghidra`,
  subject SHA256 ve procedure parametresi istenen hedef/fonksiyonla uyumludur.
  Binding sözleşme hash'ini, hedefi ve gerçek native operation identity'yi taşır.
- `checksum(3)=18` için finite verified proof referansları
  **#64, #66, #75, #93, #95, #115, #117**. **#132** coverage sonucu
  `satisfied=true`, `missing=[]`. Son Critic **#109** `sufficient` ve 18
  sonucunu verir; etkin karar `scoped_claims_verified`.
- Doğal **#54 claim_refs_outside_decision** hatası kaydedildi. Aynı mantıksal
  kararın tek repair'i, modelin yeni **#57** kararıyla kabul edildi;
  **#58** repair receipt'i saklandı. Yanlış ilk cevap değiştirilmedi.
- İlk Planner/Analysis kararlarının doğru `checksum(3)` kapsamındaki yanlış
  **0** dönüş iddiaları, bağımsız **#38, #40** kanıtlarıyla `refuted` kaldı
  (gerçek sınırlı sonuç 18). Kapsamın doğru olması sayısal hatayı geçerli
  yapmaz. Sonraki 18 iddiaları yeni gerçek model kararlarıdır; eski 0 cevabı
  veya verdict değiştirilmedi.
- Toplam **10 inference**, **2 native dispatch** (1 radare2/rabin2 fonksiyon
  envanteri + 1 gerçek Ghidra decompilation), **9 objdump claim kontrolü**.
  28 task/attempt ve 143 evidence kaydı vardır.

Test sürücüsü final checkpoint'i ilk okurken readonly okuyucudan geçici
`None` aldı ve hatalı biçimde son durum sandı. İlk worker daha sonra görünmez
oldu; nedenine ilişkin doğrulanmış sinyal kaydı yoktur. Bu olay **kontrollü
SIGKILL testi sayılmadı**. Sürücüye bounded readiness bekleme eklendi.
Mevcut aynı RUN_ID yeni inference/native/decoder olmadan geri açıldı; aynı
task/receipt/evidence hash'leri doğrulandı. Böylece tamamlanmış analiz tekrar
üretilmedi.

Ardından gözetimi sürdürülen ayrı test worker'ı, yine aynı RUN_ID'nin gated
resume noktasında, gerçek Ghidra çocukları kapalıyken **pidfd üzerinden
SIGKILL** ile kesildi (PID **90812**, return code **-9**). Sonraki **üç resume**
boyunca yukarıdaki sayaçlar, task/attempt/import/evidence hash'leri, sözleşme ve
scope coverage değişmedi. İlk supervisor denemeleri ile son kontrollü testin
logları ayrı korunur; kanıt manifesti `complete_recovery.py` ve
`live-gemma-configured/proof.json` dosyalarına bağlanır.

Bu canlı kesinti **Ghidra çalışırken uygulanmadı**; native cleanup ve kalıcı
kanıtlar sonrasında uygulandı. Devam eden belirsiz native çağrı testi yukarıdaki
scripted süreç testidir. Son genel durum mevcut kapsam politikası gereği
`partial`, `goal_verified=false`; finite sözleşmenin karşılanması bütün
programın doğrulandığı şeklinde sunulmaz.

Bu tur kaynak değişiklikleri:

| Dosya | Sorumluluk |
| --- | --- |
| `app/rea_task_contract.py` | Tek immutable sözleşme, üretim şeması, intent admission, sonuç/coverage kontrolü |
| `app/rea_run_coordinator.py`, `app/rea_durable_analysis.py` | Kalıcı config pin, operation admission ve değişiklik tespiti |
| `app/rea_llm_orchestration.py` | Bütün roller, repair, native evidence binding, ara/final checkpoint ve CLI |
| `app/rea_decision_repair.py` | Mevcut red/repair sınıflandırması ve ortak citation şeması projeksiyonu |
| `app/rea_agent_tools.py`, `app/rea_claims.py` | Native/decoder girişinde aynı sözleşmeyle tekrar denetim |
| `app/rea_decision_routing.py`, `app/rea_critic_routing.py`, `app/rea_quality_routing.py` | Handoff/review sırasında aynı sözleşme ve anyOf citation remap |
| `app/rehkc_goal_ui.py` | Geliştirme arayüzünde özel sözleşme kopyası/hash/argv/resume pin'i |
| `tests/test_task_contract*.py`, `tests/task_contract_crash_worker.py`, `tests/task_contract_live.py` | Model-free scope, recovery, offscreen arayüz ve ayrı opt-in canlı sürücü |

Önceki audit uygulaması/testleri, SQLite düzeltmesi ve değerlendirme/turnuva
kaynakları bu tur değiştirilmedi. Manifest kaynak hash'lerini ve eski kayıtların
koruma karşılaştırmasını içerir.
Önceki işlev/turnuva/audit kanıt köklerinde hash'lenen **539 dosya** için
değişiklik veya silinme bulunmadı.

Halen sınırlar:

- Exact sembol/hex kimliği kullanılır. Sembol ile başka adres/alias'ın eşitliği
  kendiliğinden yetki genişletmez; model istenen kimliği kullanmalıdır.
- Genel sözleşme çoklu çiftleri taşır; mevcut bağımsız claim motorunun gerçek
  yeteneği tek SysV AMD64 int32 girdili ELF fonksiyonlarıyla sınırlıdır.
- Tek Gemma'nın üç rolü bağımsız model doğrulaması değildir; bağımsızlık
  yalnız mevcut sınırlı byte/objdump evaluator'ındadır.
- Yeni bir gerçek Windows/uzak Lab Worker sözleşme protokolü veya VM işlemi
  eklenmedi. Signed remote receipt'leri yeniden yazarak sahte binding üretilmez.
- Eski failed/partial sonuçlar tarihsel olarak başarısız kalır. Yeni kod,
  mevcut code pin kuralını gevşeterek eski koşuyu değiştirmez.

Turnuva/değerlendirme runner'ı, model indirme/yükleme, kurulu 0.4.0, VM,
snapshot, ağ veya Procmon üzerinde bu çalışma kapsamında işlem yapılmadı.
