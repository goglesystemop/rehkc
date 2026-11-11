# Kanıta dayalı sınırlı model geçişi

11 Kasım 2026. Başlangıç `5e75feb`, dal `feat/local-orchestration-core`.
Bu opt-in geliştirme kurulu REHKC 0.4.0'a uygulanmadı. Makine tarafından
okunabilir sonuçlar `MODEL-QUALITY-ROUTING-EVIDENCE.json` içinde bulunur.

## Kapsam ve davranış

`rea_quality_routing.py`, mevcut TaskStore/EvidenceStore/RunCoordinator üzerinde
sürümlenmiş bir review workflow'udur; ikinci scheduler, görev veritabanı veya
native executor değildir. Tamamlanmış statik analizde bağımsız claim_verdict
ve sınırlı prose guard ile belirlenen model hatalarını başka bir yapılandırılmış
modelin değerlendirmesine taşır. Eksik kanıt, desteklenmeyen binary semantiği,
bağımsız verifier çatışması veya tek başına Critic `insufficient` kararı model
yetersizliği sayılmaz. Üçten fazla bağımsız input kapsamı bu küçük dilime sığmaz;
yeniden analiz veya sınırsız alt görev üretmek yerine kapsam sınırı raporlanır.

Profiller isimden bağımsızdır: LM Studio, Ollama ve mevcut ChatGPT OAuth adapter'i.
Önce yerel adaylar, sonra yetkili bulut adayları değerlendirilir. Kurulu model,
yükleme izni, boş RAM, gerçek loaded context ve JSON readiness gözlemleri
kullanılır. `priority` operatörün tercihi; `family` operatör metadata'sıdır.
Bunlar ölçülmüş uzmanlık veya üstünlük skoru değildir. Henüz genel corpus
benchmark'ı veya öğrenen rol/kalite/maliyet optimizasyonu uygulanmadı.

Her yeni adayda bir gerçek structured-output readiness çağrısı ve mevcut
`LlmAnalysis.decide` ile Critic kararı kullanılır. Gerekirse mevcut tek karar
repair'i devreye girer. Tool calling bu review için gerekmez ve açılmaz.
`context_limit_verified=false`: yüklenmiş context gözlenir; maksimum context
stres testi veya her uzun girdide kalite garantisi verilmez.

Başarı için yeni kararın orijinal bağımsız input/fonksiyon kapsamlarını yeniden
doğru iddia etmesi ve bu iddiaların mevcut byte validator ile doğrulanması
gerekir. İlgisiz doğru bir iddia veya modelin kendi `sufficient` beyanı yeterli
değildir. Ana açıklama hâlâ deterministik kanıt şablonudur; ham açıklamaların
genel doğal dil doğrulaması yapılmaz. `quality_resolved` yalnız bu sınırlı
kontrollerin sonucudur; genel durum `partial`, `goal_verified=false` kalır.

## Kalıcı kayıt, bütçe ve güvenlik

Kaynak run tamamlanmış olmalı; target SHA256, evidence hash'leri ve tamamlanmış
task receipt'leri doğrulanır. Önceki model kimliği, karar ve history değiştirilmez.
Eski guard sürümünden gelen paragraph güncel sınırlı denetimle yeniden incelenebilir;
bu yeni gözlem parent run'a kaydedilir, kaynak geçmiş yeniden yazılmaz.

Mevcut coordinator parent'a kaynak/policy/source-code pin'i; child'a değişmez
model kimliği verir. Child ID önce parent `once` checkpoint'inde ayrılır;
`new_run_id` yalnız yeni child oluşturmak içindir, config doğrulamasını atlamaz.
Child oluşturulduktan sonra süreç ölürse aynı ID ile yeniden keşfedilir.
Kaynak causal DAG atomik import edilir; referanslar gerçek yeni evidence
ID'lerine eşlenir ve origin RUN_ID/evidence ID/row SHA256 tutulur. Eksik referans
yerine yeni sayı uydurulmaz. Önceden tamamlanmış verdict'ler tekrar değerlendirilmez;
yeni modelin yeni iddiaları ayrıca doğrulanır. Native araç veya örnek yürütülmez.

Başlangıç modeli dahil en çok üç farklı model; en fazla iki yeni aday.
Denemeler, readiness ve repair çağrıları parent'ın ortak çağrı/token/cost
rezervasyonuna girer; kaynak run'ın önceden tüketilmiş rezervasyonları da
başlangıç maliyeti olarak sayılır. Ollama'nın bir transport retry ihtimali için
en kötü durum önceden ayrılır. Bu sayılar her zaman gerçek faturalandırılmış
token sayısı değildir; gerçek usage ayrıca inference receipt'inde tutulur.
Kalıcı wall deadline resume ile uzatılmaz. Coordinator'ın mevcut active-window
rezervasyonları korunur; birden fazla pencere gerçek geçen süreyle karıştırılmaz.

`routing.prepare` ve `routing.inference`, mevcut coordinator operation/authority
sözleşmeleridir. Model yüklemesinin veya inference'ın receipt'i yoksa sonuç
belirsizdir; otomatik tekrar veya farklı modele kaçış yapılmaz. İnceleme gerekir.
Tamamlanmış response receipt'i varsa aynı semantik JSON isteği tekrar
gönderilmeden döner. JSON nesne sırası istek kimliğini değiştirmez.
Yetki/güvenlik reddi, model/target kimliği değişmesi ve iptal eskalasyonla aşılamaz.
CLI, güvenli duruşu RUN_ID içeren `paused` sonuçla gösterir; eski kaynak rapor kaybolmaz.

## Model yükleme ve bulut yetkisi

Yalnız sunucu envanterinde zaten bulunan model yüklenebilir. İndirme, runtime
güncelleme, shell veya başka modelleri unload etme yoktur. LM Studio load sonrası
diğer instance'ların korunduğu ve gerçek instance/context kimliği kontrol edilir.
Ollama'da başka aktif model varsa implicit eviction riski nedeniyle yeni görev
başlatılmaz. Ortak private resource directory'deki platform lock'u bu router'ı
kullanan süreçleri origin bazında serileştirir. Farklı dizin kullanan veya harici
GUI/istemcilerin kaynak yönetimi üzerinde dağıtık kontrol garantisi verilmez.
LM Studio envanteri ağırlık digest'i vermiyorsa doğrulanmış weight hash iddia edilmez.

Bulut için üçü birlikte gerekir: yapılandırılmış model, açık OAuth store referansı
ve bu binary SHA256 için goal/evidence aktarım izni. Bu review kanıt gerektirir;
yalnız goal izni yeterli değildir. `cloud_auth_directory` token içermez; mevcut
operatör hesabının korumalı REA OAuth dizinine referanstır. Kurulu 0.4.0'ın auth
dizini otomatik seçilmez/kopyalanmaz. OAuth genel API anahtarı değildir; mevcut
`ResponsesTransport` korunur. CloudConsent yalnız envelope ve mevcut evidence
ID'lerinden oluşan dar review constraints alanını aktarır; genel metadata/code
forwarding açılmaz. Gerçek outbound projection hash'i mevcut adapter'da saklanır.

`cost_per_call_micros` operatörün muhafazakâr rezervasyonudur; mevcut OAuth
transportunda server-side token/fatura üst sınırı garantisi yoktur. Bu sınır
yetersizse çağrı gönderilmez. Politika/model/target değişecekse yeni run gerekir.

## Kullanım

Yeni statik analizde opt-in:

```bash
python3 -B app/rea_llm_orchestration.py /absolute/known.elf \
  --engine /absolute/development/rea-engine --goal 'Fonksiyonun davranışını incele' \
  --provider lmstudio --base http://127.0.0.1:1234 --model INSTALLED_PRIMARY \
  --durable --state /absolute/private/analysis.sqlite \
  --quality-policy /absolute/private/policy.json
```

Önceden tamamlanmış run'da motorları başlatmadan:

```bash
python3 -B app/rea_quality_routing.py /absolute/known.elf \
  --source-state /absolute/private/analysis.sqlite --source-run SOURCE_RUN_ID \
  --state /absolute/private/routing.sqlite --policy /absolute/private/policy.json
```

İkinci komuta `--resume ROUTING_RUN_ID` eklenir. İlk komutta kaynak analiz için
`--resume SOURCE_RUN_ID`, routing için ayrıca `--quality-resume ROUTING_RUN_ID`
kullanılır. Aynı policy ve kaynak kimlikleri korunmalıdır. Tamamlanmış routing
offline okunabilir; yeni inference gerekmez. Bu dilimde GUI profil editörü eklenmedi.

Yerel-only politika örneği (model adını ve dizini kendi kurulu profiline göre seç):

```json
{
  "schema": "rea.quality-routing/1",
  "profiles": [{
    "id": "alternate-local", "provider": "lmstudio",
    "base": "http://127.0.0.1:1234", "model": "INSTALLED_ALTERNATIVE",
    "family": "operator-declared", "tasks": ["bounded-static-review"],
    "context": 16384, "memory_mib": 10000, "allow_load": false,
    "priority": 0, "cost_per_call_micros": 0
  }],
  "limits": {"models": 3, "model_calls": 12, "tokens": 1048576,
             "seconds": 900, "cost_micros": 0},
  "resource_directory": "/absolute/private/shared-model-leases",
  "cloud_consent": null,
  "cloud_auth_directory": null
}
```

Geliştirme runtime'ı ve REHKC_DATA_DIR/CONFIG_DIR/TOOLS_DIR izole tutulmalıdır.
Yeni model indirme, VM/Procmon yönetimi ve 0.4.0 deployment bu görevin dışındadır.

## Test kaydı

Baseline 785/785 geçti. İlk restricted-sandbox koşusunda socket fixture'ları
engellendi; aynı paket yerel test socket erişimiyle yeniden çalıştırılıp temiz geçti.
İlk crash regresyonunda JSON alan sırası yüzünden duplicate inference bulundu;
istek hash'i semantik JSON'a bağlanarak düzeltildi. İlk OAuth fixture denemesi
sistem Python'unda PyQt5 olmadığı için çalışmadı; mevcut ayrı geliştirme runtime'ı
kullanıldı, 0.4.0'a bağımlılık yüklenmedi.

Gerçek ve fixture sonuçları ile final RUN_ID/receipt'ler aşağıdaki doğrulama
ekinde ve evidence manifestinde ayrı verilir. İlk ara koşular silinmez; son
source identity'yle eşleşmeyen koşular final kabul diye sunulmaz.

## Son doğrulama

Son app source identity:
`967d254a336d5a3bc8bc031c54f3071bd9306ea7d722479bad80b12a7548f53e`.
Son kaynakla **55 Linux paketinde 827/827** geçti: 785 baseline + 42 yeni test.
Yeni testler gerçek kaynak-kodu bilinen ELF/objdump ile sayısal doğrulama, scripted
model/izin/bütçe/kimlik kontrolü, private resource lock, RAM/context/load sınırları,
credential/aktarım kısıtları, unrelated claim ile başarı üretememe, streaming hash
ve üç gerçek test-worker SIGKILL senaryosunu kapsar. Otomatik testlerdeki model
cevapları fixture'dır. Bunlar gerçek LM Studio kabulü diye sunulmaz.

Gerçek LM Studio kabulünde değiştirilmemiş, önceki gerçek Llama başarısızlığı
`821fb6131b0245c7a8902a4bc0cd19ad` kaynak alındı. Bu arşiv koşusu yanlış 15
ve decompiler kusuru paragrafını üretmişti; yeni hata uydurulmadı. Router
otomatik olarak yapılandırılmış `gemma4-12b` alternatifini seçti, 16384 loaded
context gözledi, gerçek JSON readiness ve Critic çağrılarını yaptı.

| Kesinti | Parent RUN_ID | Child RUN_ID | Kanıtlar |
|---|---|---|---|
| Response receipt kaydı sonrası, child kararı tamamlanmadan SIGKILL | `95c102e27e964414a2b5a5e059682a36` | `93bf18c622994fa186fdce7fb776af60` | Inference receipts #39/#43; karar #46; narrative #53; geçiş #55 |
| Child Critic kararı tamamlandıktan sonra SIGKILL | `7cd45968933c415cb87a59adf2e3ad30` | `9aca696ee2034e96b2e7eb21204549d0` | Inference receipts #39/#43; karar #45; narrative #52; geçiş #54 |

İki koşuda da yeni `checksum(3)=18` iddiası bağımsız byte kontrolünden geçti.
`quality_resolved=true` yalnız belirtilen scope içindir. Her koşuda iki gerçek
HTTP inference dispatch'i vardı (readiness + Critic); SIGKILL/resume ve iki
tekrarlı resume sonrasında **iki olarak kaldı**. Parent bütçesi kaynak koşunun
bir eski çağrısını da saydığı için `model_calls=3` gösterir. Native dispatch 0;
kaynak SQLite dosyasının tam SHA256'sı ve analiz tablo hash'leri değişmedi.
Tamamlanmış routing, bütün model erişim fonksiyonları hata verecek şekilde
kapalıyken ayrıca offline resume edildi; yeni analiz satırı oluşmadı.

İkinci gerçek yön: önceki gerçek Gemma/Ghidra kaynak run'ı
`b1a1f14a4f934b668d90e376c830ce83`, eski paragraph'ın güncel retrospective
numeric audit'i üzerinden Llama'ya taşındı. Yeni parent
`432419b590984061ad82813018836446`, child
`9ac34e3d808548ef84630c032367c9dd`.
Kaynak **Ghidra #40** ve bütün history korundu. Llama'nın hem ilk cevabı hem
tek repair cevabı `missing_required_causal_refs` ile reddedildi (#104/#109).
Üç gerçek HTTP çağrısından sonra (readiness + karar + repair) yeni döngü açılmadı.
`quality_resolved=false`, `partial` ve `goal_verified=false` kaldı. Kaynağın yedi
eski çağrısıyla birlikte ortak budget `model_calls=10` oldu. Yeni native dispatch
0; iki ek resume kaynak/analiz kayıtlarını veya HTTP sayısını değiştirmedi.
Bu bir başarılı Llama düzeltmesi olarak gösterilmez.

Bu görevde Llama ayrıca yeniden, mevcut modelleri boşaltmadan yüklendi;
Gemma instance'ı ve 16K context'i korundu. Yeni doğrudan kaynak denemesi
`ab03b2ceae2d4dbfb1191349726ecbeb`, eski 15 yerine 18 yazdı ancak typed claim
üretmedi ve `insufficient` dedi. Hipotezleri genel olarak doğrulanmış değildir.
Sınırlı guard yeni actionable conflict bulmadığı için final kaynakla oluşturulan
`4c7d9afb96194bf1bba5f0baf2996d24` gereksiz geçiş yapmadı (0 yeni çağrı).
Bu kapsam/negatif kontrolüdür; yeni Llama cevabının bütünü doğrulanmış veya
Llama/Gemma arasında genel benchmark kazanılmış sayılmaz.

**Canlı bulut: doğrulanmadı / bu koşuda yapılandırma eksikliği nedeniyle blocked.**
Test politikasında cloud consent/auth directory null; hiçbir bulut inference
gönderilmedi. İzin yokken sıfır çağrı, yanlış target reddi, excerpt izni olmadan
review reddi, local sonrası izinli cloud seçimi, ortak cost bütçesi ve mevcut
ResponsesTransport'un dar constraints aktarımı fixture testleriyle doğrulandı.
Gerçek OAuth hesabı/modeli ile kota ve server davranışı ayrıca kabul gerektirir.
Ollama installed/load/context yolu da bu turda fixture düzeyindedir; canlı model
geçişleri LM Studio üzerinde yapıldı.

Son incelemede unbounded target `read_bytes` yerine mevcut streaming hash
işlevi kullanıldı; yeni bellek regresyonu eklendi. Bu değişiklik öncesindeki
`live-first`, `live-final-call`, `live-final-decision` kayıtları korunur ama final
source kabulü değildir. Son kabul yalnız `live-accepted-call`,
`live-accepted-decision`, `ghidra-source-live` ve son tam test paketidir.

0.4.0 için dosya içeriği/izin/symlink karşılaştırmasında **104562 girdide 0
değişiklik** var. VM, Proxmox, ağ, snapshot, IDA/SSH veya Procmon işlemi yapılmadı.
Model indirme/runtime güncelleme, GUI profil editörü, bütün Planning/Analysis
rollerinde mid-task model değişimi, yarım kalmış native işlemi model değiştirerek
kurtarma ve otomatik genel benchmark/routing bu küçük review diliminin dışındadır.
Eksik/yarım kaynak önce mevcut coordinator recovery kurallarıyla uzlaştırılmalıdır.
Yeni model indirme sonraki aşamada ayrıca sözleşmelendirilecektir.
