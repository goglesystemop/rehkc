# AnkaRe — Güvence sözleşmesinin aşamalı yürütmeye bağlanması

2026-11-20. Dal: `feat/local-orchestration-core`; HEAD: `4a328ed`.
Önceki sözleşme: [ANKARE-ASSURANCES.md](ANKARE-ASSURANCES.md).
Kanıt kökü: `work/ankare-phase-assurances-20261120/`.
Manifest: `ANKARE-ASSURANCES-PHASES-EVIDENCE.json`.

## Sonuç ve kapsam

Mevcut RoleModels → MeteredAdapter → RunCoordinator → `/2` receipt zincirine
explicit opt-in `/3` güvence yürütmesi bağlandı. Yeni router, scheduler, ledger,
model yönetimi veya evidence store yok. Bu tur yalnız scripted provider/fake SDK
kullanıldı; gerçek inference, model keşfi/yükleme, OAuth veya native analiz yok.
Gerçek Node public SDK köprüsü ve gerçek SQLite/coordinator çalıştı; SDK modülü
fixture'dır. Bunlar gerçek LM Studio veya model davranışı kabulü değildir.

Normal role-policy `/1`–`/2`, Responses varsayılanı ve GUI Thinking kilidi
korunur. SDK normal factory'ye eklenmedi. SDK production admission **blocked**.
Explicit experimental_decision_only, üretim yetkisi veya hard-cap ispatı değildir.

## Tek sözleşmenin yaşam döngüsü

Role-policy sürümü `/3` korunur. Eski `rea.role-guarantees/1` salt okunur proof
incelemesi aynı kalır. Yeni `rea.role-guarantees/2` aynı rol → scope/requires/proofs
alanlarını aşamalı yürütme için kullanır; bu lane'de geçmiş proof listesi boş
olabilir. Böylece yeni terminal oluşmadan geçmişte başarılı terminal bulunması
zorunlu değildir. Gereksinim adları aynı capability sözlüğüdür.

| Aşama | Gerçek kontrol ve kalıcılık | Vermediği garanti |
| --- | --- | --- |
| Pre-dispatch | Güncel role/adapter identity, target/TaskContract, messages/schema/admission hash'leri, sürüm/instance/config kapsamı ve immutable policy eşitliği; mevcut üretim politikası; varsa exact-scope historical proof kontrolü | Yeni generation'ın teslimi veya karar başarısı |
| Submission/handoff | SDK'nın gönderdiği tam submission descriptor immutable serialization ile karşılaştırılır; phase checkpoint ve provider olayı durably yazıldıktan sonra mevcut köprü ACK gönderir | Hazırlanan ayarların sunucuda uygulandığı veya ağ teslimi |
| Post-terminal | Bu request'in terminali ve `/2` outcome'u; mevcut authoritative schema/citation/TaskContract/admission; operation receipt commit'inden sonra yalnız kendi receipt zincirinin read_assurance incelemesi | Thinking enforcement, sert reasoning cap veya genel program ispatı |

Aşamalar inference binding, scope, ayrı validated_at_ns ve evidence referansı
saklar. Receipt'in kendi append zamanı da mevcut SQLite kaydında tutulur.
Pre-dispatch raporu henüz oluşmayan şartları pending olarak gösterir. Thinking
ve hard-cap bağımsız enforcement gereksinimleri geçmiş exact-scope kanıt olmadan
çağrı öncesinde reddedilir; mevcut doğrulayıcı bu garantileri zaten vermemektedir.
Delivery ve structured_decision başarısı geçmiş proof'tan yeni terminale taşınmaz.
Gerekmeyen hard-cap şartı başka bir görevde otomatik olarak zorlanmaz.

Handoff'ın `durably_prepared_before_ack` durumu kasıtlıdır: ACK öncesi hazırlık
kaydı, SDK'ya uygulanmış ayar attestation'ı değildir. Thinking/budget teslimi
ancak aynı isteğin submission → invocation → terminal zinciriyle raporlanır.
Server configuration ve budget enforcement `not_verified` kalır.

`post_terminal` settlement kaydı, kesin `not_sent` halinde terminal olmadığını
`report=null` ile açıkça taşır; isim, olmayan terminalin gözlendiğini ifade etmez.
Unknown durumda başarılı post-terminal kaydı oluşturulmaz.

## Immutable opt-in ve kullanım

Genel `make_roles()` ve GUI `/3` belgesini kabul etmez; sessiz `/2` downgrade yok.
Yeni lane programatik olarak açıkça seçilir:

1. Mevcut authoritative schema ve `phase_admission_identity(...)` ile her rolün
   TaskContract, gerçek evidence refs ve izinli eylem sınırları pin'lenir.
2. Gerçek adapter identity ve mesaj/schema hash'lerinden assurance_scope üretilir;
   profile katalog kimliğidir, SDK transport kabulü sayılmaz.
3. Mevcut RunCoordinator configuration'ında role_policy `/3`, role_models,
   role_admissions, task_contract ve assurance_mode pin'lenir.
4. `roles.bind(coordinator, existing_prepare, assured=True)` çağrılır; ardından
   aynı `roles.complete(messages, schema)` mevcut metering/receipt yolunu kullanır.

Tam kullanım örneği `tests/test_phase_assurances.py::opened` içindedir. Bu,
explicit decision-only test/yürütme API'sidir; normal LlmAnalysis/GUI factory'ye
SDK açıldığı iddiası değildir. Bu lane'de tek inference rezervasyonu mevcut
MeteredAdapter üzerinden yapılır; ayrı bütçe tablosu yoktur.

SDK için yalnız mevcut PublicSDKExperiment, aynı katalog profili ve explicit
experimental_decision_only kabul edilir. Üretim modu reddedilir. Receipt protocol
`rea.inference-outcome/2` açıkça zorunludur; legacy receipt'e düşürülmez.
Yeni lane request scope'unda assurance-v3/contract hash taşır. Eski request key'leri,
`/1`–`/2` receipt JSON semantiği veya tarihsel sonuçlar yeniden yazılmaz.

Tamamlanmış replay yalnız immutable yerel kayıtları okur. Katalog, modele erişim,
prepare veya bridge invocation yoktur. Code/config pin değişirse mevcut coordinator
reddeder; eski receipt'leri yeni kod sürümüyle zorla uyumlu gösteren bir istisna
getirilmedi. Yeni run'ın scope'u geçmiş proof'tan kopyalanarak türetilmez.

## Kurtarma ve bulunan ara sınır

- In-flight kesinti: terminal yok → unknown/approval_required; inference yeniden
  gönderilmez. Yeni coordinator penceresi mevcut active_ms bütçesini tüketebilir;
  model/token/attempt rezervasyonu ve kanıtlar tekrar oluşturulmaz.
- Terminal var, karar kabulü/outcome yok: bilinen negatif terminal_not_accepted.
  Terminalden başarı çıkarılmaz.
- Outcome var, operation receipt henüz yok: mevcut outcome korunup receipt
  uzlaştırılır; authoritative karar yeniden üretilmez.
- Receipt var, post-terminal phase henüz yok: aynı receipt'ten offline phase
  tamamlanır; inference/rezervasyon yok.
- Completed replay: iki tekrarın snapshot, model/token rezervasyonları, task,
  checkpoint, import ve evidence sayıları/hash'leri aynıdır.

İlk tam paket 27 yeni testle geçti. Ardından kaynak incelemesinde bir ara-sınır
eksikliği bulundu: eski `/2` recover yalnız outcome witness'ini parent olarak
bağlıyordu; `/3` post-terminal okuyucu tam causal zinciri arıyordu. Yalnız kalıcı
`/3` pre-dispatch witness bulunan task için aynı task-agent'ın kayıtları recovery
receipt'ine bağlandı. Terminal-only durumunun negatif outcome'u yine mevcut
`once`/outcome checkpoint'ine atomik ve idempotent yazılır. Eski `/1`–`/2` recovery
branch'i aynı kaldı. İki ayrı SIGKILL regresyonu bu sınırları kapsar.

ACK/handoff write hatasında fake SDK `.respond()` hiç çağrılmaz. Kayıt güvenle
kesin not_sent diyemiyorsa conservative unknown korunur; yeni inference yoktur.
Pure pre-dispatch garanti reddi ise provider'a geçilmeden not_sent olarak
settle edilir. Başarılı terminal, başarılı karar ve başarılı hedef birbirinden
ayrıdır; tüm yeni sonuçlarda goal_verified=false.

## Son kaynakla kalıcı scripted kabul

Aşağıdaki koşular `final-scripted/` altındadır. Native/tool dispatch, gerçek yerel
ve bulut inference sayısı her satırda **0**. Respond sayısı yalnız fake SDK'dır.
Her satırda iki offline replay uygulandı; evidence/checkpoint ve model/token/attempt
rezervasyonları değişmedi. Unknown task reconciliation durum/reason değişiklikleri
ve mevcut active_ms recovery penceresi ayrıca raporlanır.

| Koşu / RUN_ID | Fake respond | Durum / receipt | Kanıt |
| --- | ---: | --- | --- |
| accepted — 90830a9b3e0a4982847f7e3026b77149 | 1 | decision_accepted / #9 | pre #3, handoff #4, terminal #7, outcome #8, post #10 |
| negative — 09634c56b06b4349b41f474d3005683c | 1 | terminal_rejected / #9 | aynı zincir; structured_decision not_verified |
| inflight — b209b313d1ab4653adedce16fb9b3f37 | 1 | unknown / receipt yok | gerçek test worker SIGKILL; yalnız pre/handoff |
| ack_failure — 4cea3667abcf47cd9babaf9befdf4211 | 0 | unknown / receipt yok | pre var; handoff checkpoint yazımı reddedildi |
| pre_rejected — 3894dd2609294855871cf373eb8a8811 | 0 | not_sent / #5 | eksik hard-cap kanıtı; terminal yok |

Fixture usage'ı kabul ve negatif terminal için input=10, output=10, total=20;
reasoning kesin sayı değil, approximate=4 ve exact=null. Gerçek model usage'ı
olarak sunulmaz. Konservatif token rezervasyonu 20480, model_calls=1; observed
usage ayrı raporlanır. Unknown kullanım sıfır gerçek tüketim diye yorumlanmaz.

Final scripted kabulün strace connect kaydında **0 connect çağrısı** vardır.
İlk strace denemesi sandbox ptrace kısıtı nedeniyle başlamadı; bu log korundu,
izinli ortamda scripted sürücü yeniden çalıştırıldı. Bu bir model retry değildir.

## Regresyonlar ve ilk fixture hataları

Yeni paket: **29 test**. Geçerli üç aşama, future-proof gerektirmeyen preflight,
konfigürasyon/rol/target/schema/instance/config/runtime/capability değişimleri,
foreign evidence, yanlış girdi/motor, historical scope mismatch, bütçe tükenmesi,
ACK ve kalıcı yazım hatası, negatif/unknown/not_sent, dört SIGKILL sınırı ve iki
replay kapsanır. Normal factory ve SDK üretim engeli de test edilir.

İlk test sürücüsünde unknown recovery penceresinin active_ms tüketimi ve task'ın
unknown→approval_required uzlaştırılması yanlış biçimde bit düzeyinde sabit
sayılmıştı. Kontrol, mevcut sözleşmeye göre ayrıldı: completed replay tamamıyla
sabit, unknown recovery'de yalnız mevcut pencere/status değişimi izinlidir;
model/token/attempt ve evidence/checkpoint tekrarları hâlâ reddedilir. Bir test
fixture'ının ortak requirements listesini değiştirmesi de kopya kullanılarak
çözüldü. İlk başarısız loglar tutuldu; production kontrolü veya validator gevşetilmedi.

Son sabit kaynakla tam paket: **89 paket, 1435 test; 1433 başarılı, 0 hata,
2 mevcut skip**. Sonuçlar `stabilized-regression/summary.json` ve manifesttedir. Önceki 88 paketin hepsi yeni phase paketiyle birlikte
çalıştırılır. İki Codex native-probe skip'i önceki blocked testlerdir; yeni canlı
kabul gibi sunulmaz. Windows/Procmon isimli regression paketleri fixture testleridir;
VM veya gerçek Procmon işlemi yapılmadı.

## Değişen modüller ve kalan gerçek sınırlar

- rea_role_policy.py: aynı `/3` policy'nin phased alt sürümü, explicit binding,
  authoritative admission identity ve scoped görev doğrulaması.
- rea_role_models.py: opt-in bind ve mevcut MeteredAdapter'e aşama bağlamı;
  normal `/1`–`/2` atamalarına yeni inference yolu eklenmedi.
- rea_inference_receipts.py: yalnız opt-in durumda mevcut observer/save/recovery
  sınırlarına phase guard'ları. `/2` receipt şekli aynı.
- rea_model_capabilities.py: aynı proof sözlüğünde pre/handoff/post değerlendirme;
  yalnız güncel role receipt'inin incelemesi.
- tests/test_phase_assurances.py ve bu rapor/manifest yenidir.

| Alan | Son durum |
| --- | --- |
| Explicit `/3` phase-aware decision execution | Scripted provider + gerçek coordinator/Node bridge ile doğrulandı |
| Schema/citation/TaskContract/admission | Mevcut authoritative validator; pozitif/negatif ayrımı korundu |
| Unknown/replay ve negatif usage | Mevcut `/2` ledger/receipt üstünde doğrulandı |
| SDK production admission ve genel role factory | blocked / açılmadı |
| GUI Thinking ve normal Responses | Aynı; bu tur GUI veya inference değişikliği yok |
| Server ayarı attestation / Thinking enforcement / hard-cap | not_verified; yeni ispat yok |
| Gerçek modelle yeni `/3` koşu | Çalıştırılmadı; bu görev modelsizdir |

Teknik tercih: üretim admission ile belirli bir generation'ın yerel karar kabulü
ayrı kalmalıdır. Daha fazla inference yapmak eksik enforcement attestation'ını
çözmez; bu tur yeni deney veya ikinci güvence sistemi önerilmiyor. Sonraki değerli
alan kullanıcının belirlediği dinamik context, mevcut kanıtların geri çağrılması
ve kalıcı analiz devamlılığıdır. Bu kapsam burada başlatılmadı.

Tarihsel kayıtlar ve başarısız sonuçlar korundu. LM Studio/Responses varsayılanı,
GUI kilidi, OAuth, turnuva, REHKC 0.4.0, VM'ler ve Procmon değişmedi.
Commit veya push yapılmadı.
