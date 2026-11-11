# Ortak politika altında Critic model geçişi

11 Kasım 2026. Başlangıç `d814211`, `feat/local-orchestration-core`.
Bu opt-in geliştirme yerel statik analiz CLI'sine uygulanır. Kurulu 0.4.0'a
deployment, yeni model indirme veya VM/Procmon işlemi yapılmadı.
Sonuçların makine tarafından okunabilir kaydı `CRITIC-MODEL-ROUTING-EVIDENCE.json`.

## Değişiklik ve sözleşme

Mevcut DecisionRouter, RunCoordinator, TaskStore/EvidenceStore, bounded scheduler,
native receipt ve lease kuralları genişletildi. Yeni scheduler/store/daemon yok.
Policy profile `tasks` listesine `critic` eklenmesi ortak Critic yolunu etkinleştirir.
Eski yalnız `planning`/`analysis` profilleri eski Critic davranışını korur.

Yeni `rea_critic_routing.py`, Critic'in şeması geçerli cevabını da kontrol eder:

- Typed claim'ler mevcut `core.claim_verify` ile bağımsız ELF/objdump byte
  doğrulamasından geçer. Native target çalıştırılmaz; yeni Python/shell üretilmez.
- Mevcut sınırlı EN/TR `audit` ve `facts_from` kullanılır; ikinci bir NLI sistemi
  veya doğrulayıcı yazılmaz. 15/18 gibi sayı/prose çelişkileri ve desteklenmeyen
  motor kusuru atıfları audit'e bağlanır.
- Bağımsız kanıtlar çelişirse `validation_conflict` olur; bu model yetersizliği
  sayılıp başka modele oylatılmaz. Unsupported byte semantics, `unverified`,
  `insufficient` veya `goal_verified=false` tek başına model geçişi tetiklemez.

Geçiş için mevcut güvenli schema/format/causal-ref veya receipted transport hatası
ya da bağımsız kontrolün yakaladığı yanlış iddia/açıklama gerekir. İptal, target/model
kimliği değişmesi, yetkisiz operation ve receipt'siz belirsizlik bu yolla aşılamaz.
Bir modelin daha yüksek güven bildirmesi veya üç modelin aynı yanlış 15'te
anlaşması bağımsız kanıt değildir. Ham model açıklaması genel olarak doğrulanmaz.

## Kalıcı review kapsamı

Review başlamadan gerçek analiz observation ID/row hash'leri ve ilk causal refs
`stage/{logical decision}/review-scope` ile sabitlenir. Son gözlenen tool sonucu/
hatası görünür ve required citation olur. Aynı kanıtta farklı bir Critic çağrısı
aktif/unknown review'ı geçemez; kapanmış scope'un sonucu uygun refs ile tekrar
kullanılır. Yeni audit, model cevabı veya confidence değişimi yeni review açmaz.
Yeni gerçek engine observation/failure ayrı scope açabilir. Claim doğrulamaları
scope içinde toplanır; kendi oluşturdukları satırlar scope'u kendiliğinden yenilemez.

Her Critic kararı için kaynak claim/validator/audit referansları
`critic-check/{source decision}` altında sabittir. İlgili proof set'i daha sonraki
paralel model veya audit satırlarına göre değişmez. `critic_quality_assessment`;
source ID, scope, kendi verdict'leri, proof/audit refs, conflict ve sınırlı sonucu
kalıcı kaydeder. Dışarıdaki genel collector aynı claim task receipt'lerini tekrar
kullanır; objdump'u tamamlanmış adım için yeniden çalıştırmaz.

Yanlış primary kararında alternatif için ek proof/audit bağlamı ayrı immutable
`review-context` checkpoint'inde hazırlanır. İlk modelin input'u değiştirilmez.
Yeni required IDs gerçek parent kanıtlarıdır; isteğe bağlı eski model metinleri
bağlam bütçesi için çıkarılır ve bu açıkça işaretlenir. Çocukta gerçek shared-ref
ID'lerine eşlenir. Excerpt içindeki bilinen referans alanları da eşlenebilir;
`expected_return`, argüman veya adres **asla düzeltilmez/yeniden yazılmaz**.

Alternatif cevap parent'a provenance ile provisional `agent_decision` olarak
aktarılır; root schema/ref/action denetimi ve mevcut byte/audit kontrolü tekrar
uygulanır. Yanlış alternatif kanıtı silinmez ve kabul edilmez. Modelin kabul
edilen sonucu stage final + scope final checkpoint'lerinde seçilir. Eski
`claim_review` aynı scope için yeni bir logical karar/repair döngüsü açmaz.
Çözülememiş yanlış Critic kararının `sufficient` demesi analizi başarılı kapatmaz;
`critic_quality_unresolved` ile durur. Gerçek `insufficient` mevcut bounded
Planning → Analysis followup yolunu korur; model değişimi native hak yaratmaz.

## Ortak bütçe ve recovery

Planning, Analysis ve Critic aynı parent çağrı/token/süre/cost rezervasyonunu ve
başlangıç dahil en çok üç farklı model sınırını paylaşır. Zaten kullanılmış
Gemma'nın Critic rolüne atanması yeni model slotu tüketmez. Model değişimi
logical kararın **toplam tek repair hakkını sıfırlamaz**. Kalite nedeniyle başka
modele geçiş, aynı modele sınırsız yeniden değerlendirme değildir.

Child yalnız karar üretir; registry'sinde native analysis operation yoktur.
Doğrulama parent'ın `core.claim_verify` task'ıdır. Yeni analiz önerisi doğrudan
çalıştırılmaz; mevcut novelty, evidence, authority, tool budget ve Ghidra lease
kontrollerinden geçen Planning/Analysis yolu gerekir. Final followup Critic'inin
`allowed_actions=[]` sınırı korunur. IDA/Ghidra ve diğer mevcut yollar yeni flag
olmadan değişmez; opt-in hâlâ local-static kapsamındadır.

Primary/candidate response receipt'i, bağımsız validator receipt'i, provisional
import, quality assessment ve scope close ayrı crash sınırlarıdır. Tamamlanmış
karar/claim/evidence resume'da okunur. Receipt öncesinde worker ölürse model
sonucu varsayılmaz ve başka modele kaçılmaz. Code/config/model/target pin'leri
gevşetilmez. Tamamlanmış run'ın offline okunması model servisini kapatmadan,
transport/native çağrılarını engelleyerek ayrıca sınanmıştır.

Mevcut cloud consent/auth dizini ve OAuth transportu kullanılır; yeni API anahtarı
veya abonelikten genel API yetkisi türetilmez. Hedef SHA256 + goal + excerpt izni
ve açık operatör OAuth store'u olmadan cloud adayına veri gitmez. Bu görevde
canlı cloud/Ollama kabulü yapılmadı. Mevcut cloud cost rezervasyonu operatör
tahminidir; server-side kesin fatura limiti olduğu iddia edilmez.

## Kullanım

Mevcut geliştirme CLI'si ve policy biçimi korunur:

```bash
python3 -B app/rea_llm_orchestration.py /absolute/known.elf \
  --engine /absolute/development/rea-engine --goal 'Fonksiyonu statik analiz et' \
  --provider lmstudio --base http://127.0.0.1:1234 --model INSTALLED_PRIMARY \
  --context 16384 --output-tokens 1024 --durable \
  --state /absolute/private/state.sqlite \
  --decision-policy /absolute/private/policy.json
```

`rea.decision-routing/1` policy'de alternatif profile örneği:

```json
{
  "id": "alternate-local", "provider": "lmstudio",
  "base": "http://127.0.0.1:1234", "model": "INSTALLED_ALTERNATIVE",
  "family": "operator-declared", "tasks": ["planning", "analysis", "critic"],
  "context": 16384, "memory_mib": 10000, "allow_load": false,
  "priority": 0, "cost_per_call_micros": 0
}
```

Tüm policy'nin limits/resource-directory/cloud alanları önceki
[Planning/Analysis sözleşmesiyle](DECISION-MODEL-ROUTING.md) aynıdır. Aynı komutta
`--durable` yerine `--resume RUN_ID`, aynı policy/goal/target/toolchain/code ile
kullanılır. Önceki ayrı `--quality-policy`/legacy `--allow-cloud` ile birleştirilmez;
ortak bütçeyi sıfırlayan bağımsız campaign açılmaz. GUI profile editörü bu dilimde yok.

## Testler ve gerçek kabul

Baseline **856/856** geçti. Son kaynakta **57 Linux paketinde 888/888**: yeni
32 test ve bütün eski testler. Yeni testler known-source ELF üzerinde gerçek
objdump doğrulaması, scripted model davranışı ve beş gerçek test-worker SIGKILL
senaryosunu kapsar. Fixture verifier-conflict verisi gerçek bağımsız motor
çelişkisi olarak sunulmaz. Otomatik model cevapları gerçek LLM kabulü değildir.

Test edilen negatif durumlar: geçerli JSON içinde yanlış 15, typed 18/prose 15,
kanıtsız Ghidra suçlaması, üç modelin yanlış 15'te anlaşması, unsupported syscall
semantiği, haklı insufficiency/unverified, iptal, kimlik değişimi, unsafe action,
cloud izni yokluğu, ortak budget ve model slotu, modeller arasında tek repair,
aynı scope'a audit eklenmesinin yeni model çağrısı açmaması.

Canlı testler mevcut LM Studio'da `dolphin3.0-llama3.1-8b` primary ve
`gemma4-12b` alternatifle, 16384 context / 1024 output / reasoning off; gerçek
Ghidra 12.1.4 üzerinde yapıldı. Bu isimler kabul profilidir, ürün sabiti değildir.
Model dosyası veya runtime indirilmedi; mevcut instance'lar korundu.

Kontrollü hata enjeksiyonları açıkça etiketlidir: arithmetic primary Critic'in
gerçek yanıtındaki citations transport sonrası bozulur; branch'te gerçek tool
refs kullanılarak yanlış typed 15 ve Ghidra atfı test transkripsiyonu yapılır;
loop'ta typed 18 korunurken prose 15 + Ghidra atfı eklenir. Özgün model cevabı
ayrı tutulur. Bunlar kendiliğinden model hatası diye sunulmaz. Alternatifin cevabı,
Ghidra çıktısı ve bağımsız sonuçlar değiştirilmez. Gerçek doğal model failures
ayrıca evidence/loglarda korunur. Tek Ghidra operation/procedure admission'ı
engine entegrasyon testidir; genel strateji benchmark'ı değildir.

Son gerçek RUN_ID, receipt, verdict, çağrı ve scope bilgileri aşağıdaki kabul
ekinde ve evidence manifestindedir. Hiçbir test şüpheli executable yürütmez.

## Son kabul eki

Son app source identity:
`bc50c99ba2e7c930885ca510114e7c426d2b6f182ee1a2cb509735a5354d768c`.
Üç ana koşu aynı source identity ile tamamlandı. İlk loop kanıtı başarılı ve
güncel olduğu için tekrar üretilmedi; arithmetic/branch ayrı kabul dizinindedir.

| ELF | Ana RUN_ID | Seçilen Critic / quality | HTTP / decoder / Ghidra |
|---|---|---|---|
| arithmetic | `ab9051b45f964f2bb49ed301a8621745` | #103 / #109 | 10 / 2 / 1 |
| branch | `16d0a3e0b6914a3b90720566309c6221` | #100 / #104 | 17 / 5 / 1 |
| loop | `9fadf192c29f4966b2e4deb1f1336ac6` | #95 / #99 | 9 / 2 / 1 |

Her üçünde alternatif Critic'in kendi typed claim'leri `scoped_claims_verified`:
arithmetic `transform(4)=19`, ek olarak `transform(10)=37`; branch `classify(2)=-1`;
loop `checksum(3)=18`. Branch için verilen ikinci girdi 8'in tüm hedef kapsamı
bu Critic kararıyla doğrulanmış sayılmaz. Model `insufficient` demeyi sürdürdü;
genel hedef `partial` / `goal_verified=false` kaldı. Diğer iki model de dar
sayısal kontrollerin ötesinde genel eşdeğerlik kanıtı üretmiş sayılmaz.

Bağımsız test oracle'ı ayrıca `transform(4)=19`, `classify(2)=-1`,
`classify(8)=17`, `checksum(3)=18` sonuçlarını mevcut instruction evaluator ile
doğruladı. Bu sidecar test kanıtı, modelin üretmediği iddiayı SQLite'a eklemek
veya goal_verified değerini yükseltmek için kullanılmadı.

Gerçek SIGKILL sınırları: arithmetic alternatif response receipt'i tamamlandıktan
sonra child kararı bitmeden; branch primary'nin bağımsız refutation/quality kaydı
sonrasında; loop alternatif Critic kabul checkpoint'i sonrasında. Önce paralel
analyst-review tamamlandı; LM Studio/Ghidra servisleri veya başka işler kesilmedi.
Test-owned Ghidra pool her native iş sonunda pozitif drain verdi. Tamamlanmış
routing operation ve claim-disassembly task başına dispatch sayısı en fazla 1.

Üçünde aynı RUN_ID ile resume ve iki ek tamamlanmış-run resume; ardından model
request ve native execute fonksiyonları engellenmiş offline okuma yapıldı.
Analiz tabloları, evidence satırları, model/decoder/native çağrıları ve tüketim
değişmedi. Coordinator acquisition/fencing audit geçmişi normal biçimde korunur.
Aktif süre rakamları iki window rezervasyonudur; gerçek geçen süre değildir.
Ortak 24 model-call sınırı içinde 10/17/9 çağrı ve iki farklı model kullanıldı.
Her logical kararın toplam repair sayısı en fazla 1; modeller arasında yenilenmedi.

Ayrı, **değiştirilmemiş gerçek Gemma cevabı** ile haklı insufficiency kontrolü:
`b2e002f9187345e59b3231534bc53209`. Mevcut loop Ghidra kanıtı provenance ile
yeniden kullanıldı. Goal dinamik I/O ve kayıp kaynak yorumları gibi sağlanmayan
bilgiler de istedi. Gemma tek çağrıda `insufficient` döndürdü, alternatif ataması
ve yeni native dispatch 0 kaldı. Ek `checksum(1)=10` iddiası byte kontrolünden
geçse de genel eksikliği kapatmadı. Test cevabı zorla sufficient yapılmadı.

0.4.0'ın dosya içeriği/izin/symlink karşılaştırmasında 104562 girdide değişiklik
yok. Başlangıçtaki iki model instance'ı ve 16K context'leri korundu. VM,
snapshot/ağ, mevcut SSH/IDA, Procmon veya GitHub deployment işlemi yoktur.
Kalan somut sınırlar: genel prose doğrulaması/NLI ve bütün program eşdeğerliği,
ampirik rol benchmark'ı, live cloud/Ollama kabulü, GUI policy seçimi ve model
indirme bu dilimde yoktur. Gerçek engine observation dışındaki proof/audit
eklenmesi scope'u kendiliğinden yenilemez; kapsam genişletme yeni görev/policy
tasarımı gerektirir. Eski code/config pin'leriyle task migration yapılmadı.
