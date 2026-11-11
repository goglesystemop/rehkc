# Planning ve Analysis: dispatch öncesi model geçişi

11 Kasım 2026. Başlangıç `ba86eeb`, `feat/local-orchestration-core`.
Bu geliştirme CLI'sindeki opt-in dilimdir; kurulu 0.4.0 güncellenmedi.
Makine tarafından okunabilir sonuçlar `DECISION-MODEL-ROUTING-EVIDENCE.json`'dadır.

## Mimari ve kapsam

Mevcut `LlmAnalysis.decide`, `agent.decision`, `RunCoordinator`, TaskStore,
EvidenceStore ve native scheduler korunur. `rea_decision_routing.py` bu karar
sınırına bir politika ekler; ikinci orchestration çekirdeği veya görev veritabanı
oluşturmaz. Roller sabit model adına bağlı değildir. Bu dilimde `planner` ve
araç seçen `analyst` desteklenir. `analyst-review` ve normal Critic mevcut yoldan
aynı ana run bütçesini kullanır. Daha önceki tamamlanmış statik kanıt review
router'ı ayrı opt-in komut olarak çalışmaya devam eder.

Tetikleyiciler:

- Mevcut tek repair sonrasında devam eden düzeltilebilir JSON/şema/kanıt referansı
  hatası; güvenilmeyen operasyon veya alan buna dahil değildir.
- Kalıcı inference receipt'ine bağlanmış model erişim hatası. Worker ölür ve
  response receipt'i yoksa bu yol kullanılamaz; sonuç `unknown`/uzlaştırma gerektirir.
- Karar `insufficient` olduğu halde yalnız denenmiş aksiyonları tekrar öneriyorsa
  ve operatör/scheduler'ın somut admission listesinde denenmemiş izinli alternatif
  varsa sınırlı geçiş. Yeni model de aynı aksiyona `sufficient` yazarak ilerleme
  kazanamaz. Sadece boş plan/`insufficient`, araç yokluğu veya kanıt eksikliği
  model yetersizliği sayılmaz. Genel doğal dil plan kalitesi/uzmanlığı kanıtı yoktur.

Yerel aday önce gelir. Role uygun profil, mevcut runtime/context/RAM gözlemleri
ve JSON readiness kullanılır. Profil önceliği ve aile adı operatör metadata'sıdır;
öğrenilmiş benchmark skoru değildir. Yükleme yalnız kurulu, açıkça izin verilen
model içindir; indirme, unload ve runtime güncelleme yoktur. Aynı private resource
dizinini kullanan süreçler origin lock'unu paylaşır. Harici GUI/diğer dizinler
üzerinde dağıtık kaynak kontrolü iddia edilmez.

## Karar ve araç sahipliği

Ana run'ın `decision/{role}/{position}` kimliği değişmez. İlk modelin orijinal
cevabı ve reddi korunur. Admission, aday ataması ve child ID ana coordinator'ın
`once` checkpoint'leriyle sabitlenir. Parent configuration tüm aday politikasını
ve ilk model kimliğini pin'ler; child configuration seçilen modeli, parent/karar
kimliğini ve dondurulmuş input hash'ini pin'ler. `loop.model` sessizce değiştirilmez.

Dondurulmuş snapshot'taki gerçek kaynak satırların hash'leri alınır. Child'a
`shared_evidence_reference` kayıtları atanır; görünür referans enum'ları ve gerekli
causal refs gerçek child ID'lerine eşlenir. Kaynak excerpt'leri talimat sayılmaz;
metin içindeki tarihsel ID'ler provenansı korunmuş kaynak içeriğidir. Yeni model
yalnız şemanın izin verdiği child referanslarını seçebilir.

Kabul edilen cevap ters eşlemeyle tekrar ana run ID'lerine çevrilir ve **ana
run'ın orijinal şeması, required refs ve allowed actions ile yeniden doğrulanır**.
Atomik `stage/{decision}/final` checkpoint'i, parent `agent_decision` kaydı ile
child karar ID/hash/provenance bilgisini birlikte tutar. Şema veya kanıt ID'leri
sistem tarafından uydurulmaz. Modelin metni/hypotheses alanı doğrulanmış binary
gerçeği sayılmaz.

Child registry yalnız karar/bağımsız claim altyapısını içerir; native operation
ve engine bağlantısı yoktur. Ghidra/radare2/RetDec dispatch'ini yalnız özgün ana
run, kendi Operation/Authority, TaskStore task/receipt ve kaynak kilitleriyle
başlatır. Mevcut tekrar denetimi, motor fallback'i ve Ghidra exclusive lease
değişmedi. IDA/Lab/dinamik profillere bu opt-in dilim henüz açılmadı; normal
mevcut analiz yolları yeni flag kullanılmadığında korunur.

## Repair, bütçe ve recovery

**Mantıksal karar başına toplam tek repair hakkı vardır.** Parent'taki immutable
repair grant aynı owner'ın tamamlanmış cevabını restore etmesine izin verir;
başka model grant'i sıfırlayamaz. İlk model iki geçersiz cevap verdiyse alternatif
model yalnız ilk cevabını sunar, yeni repair hakkı alamaz. Ayrı Planning ve
Analysis kararları kendi tek haklarına sahiptir.

Başlangıç dahil en fazla üç farklı model ana run boyunca sayılır. Aynı adayın
farklı rollerde kullanılması dördüncü model değildir; rol değişimi de limiti
sıfırlamaz. Aday slotları aynı SQLite transaction'ında değerlendirilir. Per-step
aday sayısı ve mevcut normal tur/tool/followup sınırları da korunur.

Readiness, ilk cevap, repair ve alternatif cevaplar ortak parent çağrı/token/cost
rezervasyonuna girer. Critic'in mevcut çağrıları da bu ledger'dadır. Primary'nin
mevcut issuance rezervasyonu ikinci kez ücretlendirilmez; alternatif child'ın
yerel rezervasyonu global bütçenin yerine geçmez. Ollama için bir transport retry
en kötü durumu ayrılır. Cloud maliyet rezervasyonu mevcut transport nedeniyle
operatör tahminidir, server-side kesin fatura üst sınırı değildir. Kalıcı wall
deadline resume ile uzamaz; mevcut active-window rezervasyonu ayrı gösterilir.

Primary ve alternatif response'lar aynı mevcut `routing.inference` operation'ı
üzerinden kalıcı receipt alır. Request kimliği model denemesi/mantıksal karar,
semantik JSON input ve şemaya bağlıdır; JSON alan sırası yeni çağrı oluşturmaz.
Stage etkinse initial issuance da sabittir; tamamlanmış receipt replay edilirken
yeniden bütçe ayrılmaz. Repair issuance sonrası receipt tamamlanmışsa tekrar
inference yapılmadan okunur. Receipt yoksa ikinci repair veya farklı modele
kaçış yoktur. Authority, target/model kimliği değişmesi, güvenlik reddi ve iptal
eskalasyonla aşılamaz. Belirsiz native işlem mevcut recovery kurallarıyla kalır.

## Bulut ve veri aktarımı

Mevcut REA ChatGPT OAuth `ResponsesTransport` kullanılır; API anahtarı veya
abonelikten genel API yetkisi türetilmez. Ayrı `cloud_auth_directory`, binary
SHA256'ya bağlı goal/excerpt izni ve yapılandırılmış model birlikte gereklidir.
Kurulu 0.4.0 credential dizini otomatik açılmaz/kopyalanmaz. Kanıt gerektiren bu
geçişte yalnız goal izni yeterli değildir. Şema ve allowed action sabitleri trusted
koddan gelir; modelden gelen shell/Python veya yeni yetki talebi çalıştırılmaz.

Bu turda canlı cloud veya Ollama kabulü yapılmadı; izin/transport davranışları
fixture ve eski regresyonlarla ayrılır. Başka bir model kullanılması kendi başına
bağımsız doğrulama değildir. Claim/byte validator ve evidence-only narrative
kuralları korunur. `partial` ve `goal_verified=false` başarı için kaldırılmaz.

## Kullanım

Yerel geliştirme CLI'sine yeni opt-in flag:

```bash
python3 -B app/rea_llm_orchestration.py /absolute/known.elf \
  --engine /absolute/development/rea-engine \
  --goal 'Bilinen fonksiyonu statik analiz et' \
  --provider lmstudio --base http://127.0.0.1:1234 --model INSTALLED_PRIMARY \
  --context 16384 --output-tokens 1024 --durable \
  --state /absolute/private/state.sqlite \
  --decision-policy /absolute/private/decision-policy.json
```

Resume için aynı komutta `--durable` yerine `--resume RUN_ID`; aynı hedef, amaç,
policy, toolchain ve kaynak kodu korunmalıdır. Tamamlanmış sonuç model/engine
yeniden çağrılmadan okunur. Child RUN_ID ile native workflow başlatılmaz.

Policy, önceki review politikasının aynı açık alanlarını kullanır. `schema`
`rea.decision-routing/1`, her adayın `tasks` listesi `planning`, `analysis` veya
ikisidir. Örnek:

```json
{
  "schema": "rea.decision-routing/1",
  "profiles": [{
    "id": "alternate-local", "provider": "lmstudio",
    "base": "http://127.0.0.1:1234", "model": "INSTALLED_ALTERNATIVE",
    "family": "operator-declared", "tasks": ["planning", "analysis"],
    "context": 16384, "memory_mib": 10000, "allow_load": false,
    "priority": 0, "cost_per_call_micros": 0
  }],
  "limits": {"models": 3, "model_calls": 24, "tokens": 1048576,
             "seconds": 1200, "cost_micros": 0},
  "resource_directory": "/absolute/private/shared-model-leases",
  "cloud_consent": null, "cloud_auth_directory": null
}
```

Bu ilk dilimde `--decision-policy`, sonradan ayrı run açan `--quality-policy` veya
legacy `--allow-cloud` ile birlikte kullanılamaz; ayrı bir workflow aracılığıyla
global model/bütçe sınırının sıfırlanması önlenir. Normal Critic ana run içinde
çalışır. GUI model-profili editörü ve tüm roller için öğrenen router eklenmedi.

## Doğrulama kaydı

Baseline 827/827; son kaynakla 856/856, 56 Linux paketi (29 yeni test).
Son incelemede kayıtlı alternatif transport hatasında sonraki adaya geçiş
düzeltildi: yalnız durable parent receipt'i olan child'da terminal başarısızlık
kabul edilir; kayıp receipt yine uzlaştırma gerektirir. Buna ayrı regresyon eklendi.
Yeni otomatik testlerde model cevapları fixture'dır; bilinen kaynak ELF compile
edilir, executable çalıştırılmaz. Beş gerçek test-worker SIGKILL senaryosu:
primary repair receipt'i, candidate response receipt'i, parent import, native
receipt ve receipt öncesi kayıp. Sonuncusu uzlaştırma için durur; diğerleri
tamamlanmış model/karar/native işlemleri tekrar etmeden devam eder.

İlk gerçek arithmetic kabulü başarılıydı. Sonraki branch denemesinde kabul
sürücüsünün `aynı rol => aynı inference` varsayımı yanlış çıktı: sonraki replanning
adımı aynı role tekrar başvurabiliyordu. Ürün kusuru bulunmadı. Ölçüm kalıcı
operation kimliğine bağlandı; branch/loop bu sürücüyle ayrı dizinde tekrar ölçüldü.
İlk branch kaydı silinmedi ve nihai tekrarsız resume kabulü sayılmadı. İlk arithmetic
kanıtı korundu. Daha sonraki kayıtlı alternatif transport hatası düzeltmesi app
source identity değiştirdiği için üç örnek son kaynakla yeniden kabulden geçirildi;
önceki koşular final-source kabulü sayılmadı.

Gerçek model testleri Llama/Gemma'yı gerçekten çağırır. Kontrollü senaryoda
primary Planning/Analysis yanıtının yalnız citation alanı transport sonrasında
bozulur; özgün yanıt ve müdahale ayrı kaydedilir. Bu doğal model hatası veya
kendiliğinden model yetersizliği diye sunulmaz. Adayın kabul edilen cevabı ve
Ghidra sonucu uydurulmaz/değiştirilmez. Ghidra entegrasyon profili somut tek
operation/procedure admission'ı kullanır; bu genel strateji benchmark'ı değildir.

Son gerçek RUN_ID, child, native receipt ve doğal/kontrollü hata ayrımı aşağıdaki
kabul ekinde ve evidence manifestindedir. Model indirme, VM/Proxmox/Procmon,
kurulu 0.4.0 deployment veya GitHub push yapılmadı.

## Son canlı kabul

Son app source identity:
`1fe7dfbae9a0c17eaaa442716d55bf4eff4d7d6435327113cf1cb7f291a2dd66`.
Gerçek transport LM Studio `/v1/chat/completions`; primary
`dolphin3.0-llama3.1-8b`, alternatif `gemma4-12b`, her ikisi loaded context 16384,
reasoning off / output 1024. Bu isimler kabul profilidir; ürün kodunda sabitlenmez.
Yeni model indirilmedi/yüklenmedi; başlangıçtaki iki instance kullanıldı.

| ELF | Ana RUN_ID | Aktarılan kararlar | Ghidra kanıtı | Adapter/inference çağrısı |
|---|---|---|---|---|
| arithmetic | `52f03262aa8f469e90715cba26161396` | Planner #45, Analyst #70 | #75 | 14 |
| branch | `95df850c9b044669af1c50368655beb2` | Analyst #52 | #57 | 11 |
| loop | `78aa0f39f4cb4afbb315baf057545a3b` | Planner #45/#129, Analyst #70/#161 | #75 | 18 |

Her örnekte **tek Ghidra dispatch** ve pozitif test-owned pool cleanup var.
Arithmetic'te parent import (#45) sonrası, branch'te aday Analysis response
receipt'i child kararı tamamlanmadan, loop'ta Ghidra receipt'i tamamlandıktan
sonra yalnız REA test worker'ı SIGKILL aldı. Aynı RUN_ID/child atamalarıyla
resume ve iki ek tamamlanmış-run resume'unda eski kanıt satırları ve tool/model
çağrıları korunur. Branch'teki kesilen somut routing operation yalnız bir HTTP
dispatch içerir; sonraki farklı logical decision aynı rolü kullanabilir.
Son üç koşunun hepsi adapter dispatch, gerçek response ve HTTP-wire operation
kimliği taşır. Aynı logical operation'ın HTTP dispatch sayısı en fazla 1'dir. Native dispatch sayıları üç örnekte de 1'dir.

Üç tamamlanmış gerçek run ayrıca model request/native execute fonksiyonları
hata verecek şekilde engellenerek offline okundu. Servisler kapatılmadı;
model erişimi olmadığında tamamlanmış sonucu okuyabilme testidir. Analiz
tabloları ve tüketim sayaçları değişmedi. Fencing/audit acquire-release olayları
yeni analiz veya inference olarak sayılmaz.

Kontrollü fault: arithmetic Planner; branch Analyst; loop iki rol. Her müdahalede
gerçek ilk cevap ve yalnız citation bozulmuş test cevabı saklanır. Bunlar doğal
model hatası değildir. Ek olarak primary model doğal causal-ref hataları da
üretti; bunlar SQL model_failure ve özgün response dosyalarında görünür.
Alternatif Gemma cevapları değiştirilmedi. Modellerin göreve uygun plan üretmesi
ve mevcut Ghidra'nın gerçek kanıt üretmesi doğrulandı; genel uzmanlık benchmark'ı
veya her hedefte doğru strateji garantisi verilmez.

Parent tüketim `model_calls=14/11/18`, her run'da policy üst sınırı 24;
primary, readiness, alternatif, repair ve normal Critic çağrıları birlikte sayılır.
Her logical decision için tüm modellerde toplam repair sayısı en fazla 1'dir.
İki farklı model kullanılmıştır; tekrar rol atamaları modeli yeniden saymaz.
Root'taki aktif zaman 2 pencere rezervasyonudur; gerçek geçen süre değildir,
kalıcı wall deadline değişmez. Child task/karar ID'leri manifestte bulunur.

Kaynağı bilinen örneklerin ayrı test oracle'ı, hedefi çalıştırmadan mevcut
objdump/instruction evaluator ile `transform(4)=19`, `classify(2)=-1`,
`classify(8)=17`, `checksum(3)=18` sonuçlarını doğruladı. Decoder, fonksiyon byte
hash'i ve trace hash'i `oracle-final-proof.json`'dadır. Bu oracle modelin ürettiği yeni
bir iddia veya ana run'ın SQLite'ına sonradan eklenmiş başarı değildir.
Üç normal Critic sonucu **unverified** kaldı; typed semantik kapsamın tamamlandığı
iddia edilmez. Sonuçlar `partial`, `goal_verified=false` olarak korunur.

Canlı cloud/Ollama, gerçek KDE GUI ve VM/Procmon testleri bu görevde yapılmadı.
Eski transport/izin regresyonları ve yeni cloud-admission negatif testleri geçer;
bu fixture'lar canlı bulut kabulü değildir. Kurulu 0.4.0 içerik/izin/symlink
karşılaştırmasında 104562 girdide değişiklik yoktur. Sonraki geliştirmeler için
somut eksikler: rol bazlı ampirik benchmark, izinli canlı cloud kabulü, GUI policy
seçimi ve tüm roller için ortak politika altında post-analysis Critic geçişi.
Model indirme ayrı kapsam olarak bekler.
