# Bağımsız binary gözlem ve kalıcı adjudication — uygulama/kabul

Tarih: 20 Kasım 2026. Dal: `feat/local-orchestration-core`.
HEAD: `4a328ed3abd1a49fd5c03f324f2c56db99127048`. Commit/push yok.
Önceden kirli çalışma ağacı korundu.

**Sonuç: bağımsız gözlem/claim ayrımı uygulandı ve gerçek binary üzerinde
çalıştı; gerçek uçtan uca Critic/adjudication kabulü BLOCKED kaldı.**
Tam modelsiz regresyon temiz. Tek yeni canlı RUN üç model yanıtından sonra,
Critic'in zorunlu context'i sığmadığı için inference gönderilmeden durdu.
Ek inference, retry, repair, fallback veya başka RUN başlatılmadı.

Kanıt manifesti: [ANKARE-NUMERICAL-ADJUDICATION-EVIDENCE.json](ANKARE-NUMERICAL-ADJUDICATION-EVIDENCE.json).
Artefakt kökü: repo ile aynı üst dizindeki `ankare-adjudication-20261120/`.
Önceki `ANKARE-HANDOFF.md`, manifesti ve iki tarihsel RUN korunmuştur.

## Değişen modüller ve sürümlü sınır

| Dosya | Uygulanan değişiklik |
|---|---|
| `app/rea_claims.py` | Claim'den bağımsız subject/değerlendirme kimliği, trusted observation handler, receipt/corpus doğrulayıcısı, ortak fact/conflict birleştirme, gözlem üzerinden claim karşılaştırması ve checkpoint recovery. |
| `app/rea_task_contract.py` | Fonksiyon/girdi kontrolünü aynı `function_input()` üzerinden paylaşma; yalnız açık `independent_master` ile gözlem temelli coverage. Legacy varsayılan aynı. |
| `app/rea_durable_analysis.py` | Opt-in `core.binary_observe/1`; aynı registry'de opt-in `core.claim_verify` operation revision 2. Her ikisinde en fazla bir attempt ve explicit checkpoint reconciliation. |
| `app/rea_narrative.py` | Opt-in coverage ile aynı `independent_facts()` doğrulayıcısını kullanma; narrative `/2`, bounded `results in` grameri, açık unchecked/audit-trigger durumu. |
| `app/rea_critic_closure.py` | Yeni coverage'ın Critic scope'una aktarımı; raw Critic kararından ayrı, `once()` ile kalıcı adjudication publication. |
| `app/rea_multistage.py` | Opt-in handoff/projeksiyon `/3`, handoff body `/2`, yeni gözlemlerin görev devri, comparison ve final adjudication bağlantısı. |
| `app/rea_llm_orchestration.py` | Yalnız yeni opt-in projeksiyonda sürümlü politika seçimi. |
| `tests/test_multistage.py` | Mevcut helper'a opt-in kurulum; eski default korunur. |
| `tests/test_adjudication.py` | 23 yeni modelsiz test, beş gerçek child-process SIGKILL senaryosu dâhil. |
| `tests/multistage_live.py` | Explicit `--adjudication` hazırlığı, üç değerlendirme tavanı/tekillik sayacı ve completed offline replay doğrulaması. |

Yeni router, scheduler, store, model katmanı veya ayrı bütçe yöneticisi yok.
RunCoordinator, TaskStore, EvidenceStore, aynı role factory ve MeteredAdapter
kullanılıyor. Coordinator/TaskStore kodu bu pakette değiştirilmedi.

Yeni kanıtlar: `rea.binary-function-observation/1`, `rea.claim-verdict/3`,
`rea.finite-coverage/2`, `rea.finite-adjudication/1`, `rea.interprocedural-result/2`.
Bunlar inference receipt `/1`–`/3` veya SDK assurance sürümleri değildir.
TaskContract `/1`–`/2`, context-policy `/1`–`/2`, eski projeksiyon `/1`–`/2`
ve eski frozen sonuçların anlamı korunur. Yeni semantik ancak immutable
`numerical_adjudication` policy ve projeksiyon `/3` birlikte seçilirse açılır.

## Güven ve doğruluk sözleşmesi

Gözlem subject'i ABI, procedure ve arguments içerir; **expected_return içermez**.
Kimlik RUN, target, TaskContract, subject, pinned decoder/limit ve evaluator
source hash'ine bağlıdır. Aynı fonksiyon/girdi için aynı operation key kullanılır.
Adres yazımı yalnız kimlikte normalize edilir; modelin raw claim'i değiştirilmez.

Değerlendirme mevcut bounded `evaluate_calls()` üzerinde yapılır. Tamamlanan
gözlem ile publication checkpoint'i atomik kaydedilir. Receipt henüz yoksa
gözlem coverage'a alınmaz. Checkpoint sonrası worker ölürse mevcut recovery
receipt'i uzlaştırır; yeni değerlendirme yapılmaz. Checkpoint yoksa unknown
korunur; otomatik retry yoktur.

Ortak `independent_facts()` kontrolü şunları doğrular:

- Yerel RUN/target/contract, canonical subject, pinned policy/evaluator/decoder.
- TaskContract evidence parent'ı, trusted core operation ve tamamlanmış receipt.
- Observation ile receipt result'ının tam eşitliği.
- Root entry/symbol/file-offset/code hash'i ve gerçek target byte eşlemesi.
- Altı decode receipt'i, kayıtlı corpus result hash'leri ve fonksiyon byte'ları.
- Claim source/index/subject, comparison receipt'i ve observed değerle status uyumu.

Decoder receipt ID'si ile decode evidence ID'si karıştırılmaz. Hash'ler journal
bütünlüğünü sağlar; host yöneticisine karşı kriptografik execution attestation
iddiası yoktur. Model, bu kayıt türünü bir action ile doğrudan üretemez.

Coverage ve narrative aynı doğrulanmış fact kümesini kullanır. `refuted` model
claim'i `verified` yapılmaz. Review doğru typed claim üretirse aynı gözlemle
karşılaştırılır; evaluator tekrar çalışmaz. Eşit sonuçların kopyaları bağımsız
iki doğrulama sayılmaz. Çatışan değer/kimlikler fact üretmez; coverage eksik kalır.
Unsupported pozitif değer taşıyamaz; unknown/pending publication proof değildir.

Adjudication raw Critic assessment'ını değişmeden tutar; `finite_result`,
`assessment_alignment`, `narrative_state`, source pins ve scope'u ayrı saklar.
Genel `goal_verified=false` ve `status=partial` sonlu kapsam tamamlansa da korunur.
Bu ilk uygulama tek declared SysV AMD64 int32 input/output ve mevcut bounded
ELF/direct-call evaluator kapsamındadır; genel executable veya bütün program ispatı değildir.

## Context projeksiyonu

Yeni `/3` projeksiyonu kaynakları silmez. Tam pseudocode, raw kararlar,
corpus/receipt bilgisi aynı SQLite'ta kalır ve immutable manifest source hash'leriyle
bağlanır. Yalnız prompttaki tekrarlar azaltıldı:

- Bir kararın claim'lerinde birebir aynı kind/ABI/procedure/citation alanları
  `claim_shared` altında bir kez taşınır; tüm claim'lere uygulanınca original
  karar tam geri kurulabilir. Authoritative karar şeması değişmedi.
- Claim verdict'te `source_decision`, aynı kimliği taşıyan `claim_ref.decision`
  üzerinden kayıpsız çözülür.
- Observation'ın gerekli subject/status/value/scope'u görünürdür; tam identity
  aynı evidence ID'nin `payload` kaynağına ve manifest hash'ine bağlıdır.
- Review/Critic için isimler zorunlu tool_result.action.procedure içinde zaten
  bulunduğundan handoff kataloğunda yalnız aynı analitik ID'ler tekrarlanır.

Retrieval/lifecycle sıralaması değiştirilmedi. Zorunlu kanıtlar sığmazsa guard
reddeder; kırpma veya çıktı onarma yoktur. İlk modelsiz geliştirme denemelerinde
context taşması görüldü ve bu kayıtlar korundu.

## Modelsiz sonuçlar

**Son sabit kaynakla 95 suite, 1553 test: 1551 başarılı, 2 mevcut optional Codex
skip, 0 başarısız.** Yeni adjudication paketi: **23/23**.
Kaynak hash'leri tam regresyon öncesi/sonrası ve canlı koşuda aynıdır.

İlk sandbox koşusunda yedi paket localhost socket açamadığı için başarısız oldu
(`PermissionError`). İlk kayıt korundu. İzole HTTP/IPC fixture erişimiyle tam
paket baştan çalıştırıldı; yalnız başarısız subset yeniden çalıştırılıp tam başarı
ilan edilmedi. Ayrı bir runner başlatma yol hatası da korunmuştur; o girişimde
test çalışmadı.

Yeni modeller kullanılmadan doğrulananlar:

- Yanlış Analysis claim + typed düzeltmesiz Review: gözlem temelli coverage tam.
- Doğru typed Review claim: eski refuted ve yeni verified karşılaştırmalar ayrı;
  **üç değerlendirme, altı decode** değişmez.
- Claim bulunmaması, Critic insufficient/complete ve sufficient/incomplete ayrımı.
- Narrative `results in` yanlışlığı, reddedilen alıntının yanlış positive olmaması.
- Unsupported; pending publication; normalize edilmiş conflict reduction;
  foreign RUN/ABI/input/corpus/parent ve eksik receipt reddi.
- Scope dışı subject'in evaluation öncesi admission tarafından engellenmesi.
- Claim-shared projeksiyonunun tam geri kurulması ve legacy coverage korunması.
- Observation checkpoint'i, comparison checkpoint'i ve adjudication checkpoint'i
  sonrasında child SIGKILL; tekrar değerlendirmesiz recovery.
- Model/evaluator in-flight SIGKILL: unknown ve sıfır otomatik tekrar.
- Completed replay snapshot eşitliği; ayrı süreçlerde tamamlanmış fixture replay'leri.

Conflict senaryosu normalized verifier fixture'ıdır; iki gerçek bağımsız motorun
çalıştığı iddia edilmez. SIGKILL testleri scripted model kullanır, canlı LM Studio
kesintisi olarak sunulmaz. Bu tur canlı worker'a SIGKILL uygulanmadı.

## Tek gerçek kabul

RUN_ID: **`fd265dc87c6f482d8e1a6b2162c1eea5`**.
Target SHA256: `69053581fb5a514424c27162dcfb5556a747595453642e1a990edd8c122512b4`.
Yeni private path/SQLite/config/source pin'i; aynı kaynak kodu bilinen ELF.
Kaynak/oracle yalnız holdout'ta; model prompt'una gönderilmedi.

Model: **gemma4-12b**, aynı Q4_K_M instance ve aynı runtime/capability snapshot.
Loaded context **47360** değişmedi; client **16384**, output **1024**.
Transport `/v1/chat/completions`, mevcut wire `reasoning_effort=none` korundu.
Bu parametrenin Thinking'i gerçekten kapattığı bağımsız doğrulanmış sayılmadı.

| Rol | Evidence | Gerçek sonuç | Input / output / total token | Serialized input |
|---|---:|---|---:|---:|
| Planner | #6 | sufficient; altı Ghidra action | 843 / 410 / 1253 | 4773 byte |
| Analysis | #49 | sufficient; üç yanlış typed claim | 4121 / 679 / 4800 | 14834 byte |
| Analyst Review | #80 | sufficient; metinsel değerlendirme, typed claim yok | 3842 / 435 / 4277 | 14768 byte |
| Critic | — | **Context admission blocked; inference gönderilmedi** | 0 | Frozen request yok |

Üç gerçek response `finish_reason=stop`, mevcut JSON/schema/TaskContract/citation
admission kabulüyle kaydedildi. Bazı rationale alanları cümlenin ortasında biter;
valid JSON ve stop, açıklamanın anlamsal olarak tamamlandığını ispatlamaz.
Üç yanıtın gerçek request/response ID, usage ve manifest hash'leri manifesttedir.

| Girdi | Analysis claim #49 | Bağımsız observation | Comparison |
|---:|---:|---|---|
| -2 | 42 | **#63 → 45** | **#69 refuted** |
| 6 | 60 | **#65 → 93** | **#71 refuted** |
| 12 | 114 | **#67 → 129** | **#73 refuted** |

**6 gerçek Ghidra dispatch, 6 benzersiz objdump decode, 3 gerçek bounded
fonksiyon/girdi değerlendirmesi.** Comparison'lar evaluator'ı tekrar çalıştırmadı.
Review #80'in gerçek girdisi üç observation ve üç refutation'ı içerir; tamamını
atıf yaptı. Doğru değerler model adına typed claim'e dönüştürülmedi.

Narrative audit #75/#76/#82 aynı bağımsız fact doğrulayıcısını gerçek akışta
kullandı; `unchecked_free_text` döndü. Bu koşuda audit findings boştu; negatif
audit hacmi taşmanın doğrulanmış kök nedeni değildir. Nihai narrative_report ve
finite_adjudication aşamalarına ulaşılamadı.

## Canlı engelin kök nedeni ve preflight açığı

Temsili preflight üç senaryoda dört aşamayı tamamladı. Ancak gerçek koşuyla aynı
girdi hacmini garanti etmiyordu:

- Fixture goal **68 byte**, gerçek immutable goal **195 byte**.
- Gerçek Planner/Analysis/Review daha uzun rationale/hypotheses üretti.
- Tam Review düzeltmeli senaryonun Critic context'inde güvenli yeterli marj yoktu.

Dolayısıyla ilk preflight kapısı **fazla iyimserdi**. Modelsiz testlerin temiz
geçmesi, gerçek çok aşamalı context kabulünü ispatlamadı. Bu bir kabul sürücüsü/
kapasite açığıdır; bunu yalnız modelin hatası olarak raporlamıyorum.

Gerçek guard Critic POST'undan önce çalıştı. Hiçbir zorunlu kaynak çıkarılmadı.
Kaydedilmiş inputs/handoff/receipt'lerden salt okunur deterministik rekonstrüksiyon
**15567 / 14848 byte**, yani **719 byte fazla** gösterdi. Bu rekonstrüksiyon
gönderilmiş bir istek veya orijinal frozen Critic manifesti değildir; böyle bir
manifest henüz oluşmadı. En büyük prompt kayıtları Analysis #49 (1489 byte),
Planner #6 (1371), Review #80 (1133) idi.

Orijinal `first.json`: `status=paused`, `goal_verified=false`, reason
`Mandatory context does not fit; nothing silently removed`.
TaskStore RUN durumu **approval_required**; Critic operation generic
RecoveryRequired sınıflaması nedeniyle unknown kaldı. **Bu, uzak bir Critic
inference'ının kaybolduğu anlamına gelmez:** Critic HTTP POST/model request
gönderilmedi, dördüncü model-call rezervasyonu yapılmadı.

Gerçek RUN'da raw Critic assessment veya kalıcı final adjudication **yoktur**.
Bunların tamamlandığı iddia edilmez. Kalan bir inference slotu ikinci deneme
hakkı sayılmadı; aynı RUN yeniden çalıştırılmadı ve yeni RUN açılmadı.

## Receipt incelemesi, replay ve kaynaklar

Canlı workflow completed olmadığı için **iki completed resume uygulanmadı**.
Onun yerine iki ayrı süreçte tamamen salt okunur receipt/corpus denetimi yapıldı:

- SQLite `mode=ro&immutable=1`; writer constructor/migration/lease kullanılmadı.
- Mevcut journal read/receipt ve `independent_facts()` yöntemleri gerçek SQLite'ı
  doğruladı. HTTP, native command ve evaluator çağrıları assertion ile yasaktı.
- İki incelemenin çıktıları aynı; SQLite byte hash'i öncesi/sonrası aynı.
- Derived coverage `/2` bu üç gözlemden **satisfied=true** verdi.
- Bu sonuç yalnız ayrı `inspection-1/2.json` dosyalarında; RUN'ın orijinal
  sonucunu değiştirmedi ve **final adjudication olarak yayımlanmadı**.

| Kaynak | Yetkili tavan | Gerçek |
|---|---:|---:|
| Yerel inference | 4 | **3** |
| Provider input / output / total | Ayrı gerçek usage | **8806 / 1524 / 10330** |
| Token reservation | 139264 | **104448** |
| Active window reservation | 3600000 ms | **1800000 ms**; gerçek elapsed diye sayılmadı |
| Attempts | 64 | **25** |
| Ghidra / decode / değerlendirme | 6 / 6 / 3 | **6 / 6 / 3** |
| Cloud / retry / repair / fallback / hedef yürütme | 0 | **0** |

Provider reasoning usage 0 bildirdi; output'a yeniden eklenmedi ve bağımsız
Thinking enforcement kanıtı sayılmadı. 85 evidence, 25 task, 25 attempt,
43 checkpoint, 0 import korundu. Kendi Ghidra client PID **758271**, exit **0**;
cleanup confirmed. Altı kayıt aynı client'ı gösterir, altı süreç değildir.

## Koruma ve kalan engel

Başlangıçta hash'lenen **140 tarihsel veri/rapor/log/fixture dosyası değişmedi**;
önceki RUN'ların verdict/receipt/manifest/oracle sonuçları yeniden yorumlanmadı.
Bu pakette kasıtlı değişen app/tests kaynakları tarihsel veri sayılmadı; önceki
ve sonraki source pin'leri ayrı saklandı. Yeni başarısız RUN'ın tam kaynak
snapshot'ı `source-snapshot.tar.gz` ile korunur. Code/config pin gevşetilmedi.

SDK production block, Responses varsayılanı, GUI Thinking kilidi ve legacy
davranışları korundu. LM Studio model/config değişikliği, model load/unload,
turnuva, OAuth, REHKC 0.4.0, VM/snapshot/ağ veya Procmon işlemi yok.

**Gerçek açık engel context kapasitesi ve preflight temsilidir.** Bağımsız sayısal
gözlem yolu çalışmaktadır; canlı Critic → kalıcı adjudication → completed replay
zinciri henüz doğrulanmamıştır. Üretim veya uçtan uca kabul başarılı ilan edilmez.

Sonraki ayrı işte preflight'ın gerçek case goal/schema/source kapsamını ve
izinli model metin hacmini kullanması gerekir. Finite Critic girdisinde canonical
observation/claim/contra-evidence taşınırken tekrar eden doğrulanmamış serbest
metin için açık, sürümlü ve kaynak hash'li bounded projeksiyon değerlendirilmeli.
Zorunlu analitik/negatif kanıtları çıkarmak, context'i sessizce büyütmek veya ek
inference ile sonucu örtmek önerilmez. Bu kabulden sonra yeni optimizasyon ya da
inference zinciri başlatılmadı.
