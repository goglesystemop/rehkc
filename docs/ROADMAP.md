# REA — ana hedef ve aşamalı geliştirme yol haritası

**2026-11-11 LM Studio iki-model KDE kabulü:** [Klasör/readiness ve handoff](LMSTUDIO-KDE-HANDOFF.md)
önceki yalnız Ollama fallback kabulünü tamamlar. Mevcut model kökü yeniden okunur
ve katalogda 55 model olarak gözlenmiştir; indirme/ayar veya disk onarımı yapılmadı.
Kurulu Dolphin ve Gemma 16K context ile gerçek yanıt üretti. KDE'de kontrollü
Critic geçişleri, gerçek worker kesintileri ve tekrarsız resume kanıtları ayrı
manifestte saklanır. Uygulama çekirdeği değiştirilmedi; bu tur 17/17 GUI regresyonu.

**2026-11-11 geliştirme GUI model politikası:** [Model geçişi ekranı](MODEL-ROUTING-UI.md)
mevcut goal dialog ve CLI routing sözleşmesine bağlandı. Private/pinned policy,
linked child run okuma, geçiş/bütçe kanıtları ve eski kayıt uyumluluğu var.
897/897 Linux test; görünür KDE/Wayland'da üç ELF, gerçek LM Studio erişim
hatasından Ollama Gemma'ya geçiş, SIGKILL ve iki ek tekrarsız resume doğrulandı.
İki başarılı LLM arasında KDE kalite geçişi ve live cloud kabulü ayrı/blocked;
ilk başarısız geniş amaçlı koşu korundu. Model indirme/deployment yok.

**2026-11-11 ortak Critic geçişi:** [Kanıta bağlı Critic routing](CRITIC-MODEL-ROUTING.md)
mevcut karar politikasına eklendi. Geçerli JSON içindeki refuted sayı/prose veya
kanıtsız motor atfı da geçişe konu olabilir; insufficiency/unverified tek başına
tetik değildir. Scope, tek repair, ortak bütçe ve native owner korunur. 888/888
Linux testi, üç gerçek Llama/Gemma/Ghidra koşusu, verifier/model tekrarsız resume
ve haklı insufficient için tek çağrılı canlı negatif kontrol doğrulandı.
Scoped sayısal verdict genel prose/whole-program doğrulaması değildir; sonuçlar
partial/goal_verified=false kalır. Cloud/Ollama canlı kabulü ve GUI policy hâlâ ayrı.

**2026-11-11 dispatch öncesi model geçişi:** [Planning/Analysis handoff](DECISION-MODEL-ROUTING.md)
mevcut decision checkpoint'lerine opt-in bağlandı. Child yalnız karar üretir;
native task ana run'da kalır. Model değişimi logical kararın tek repair hakkını
veya global model/çağrı bütçesini yenilemez. 856/856 Linux testi; üç gerçek ELF'te
Llama/Gemma + Ghidra, üç canlı SIGKILL noktası ve tekrarsız/offline resume.
Kontrollü citation fault'ları doğal model hatalarından ayrıdır; normal Critic
sonuçları unverified/partial kalır. GUI policy, canlı cloud ve rol benchmark'ı
henüz tamamlanmış değildir; model indirme yoktur.

**2026-11-11 sınırlı kalite router'ı:** [Kanıta dayalı model geçişi](MODEL-QUALITY-ROUTING.md)
mevcut RunCoordinator/TaskStore'a opt-in linked review run'ları olarak eklendi.
Yerel-first aday, readiness, ortak bütçe, scoped bağımsız claim doğrulaması,
explicit OAuth/target consent ve tekrarsız response receipt recovery var.
Son kaynakla 827/827 Linux testi; gerçek Gemma geçişi/iki SIGKILL noktası ve
Ghidra kanıtını koruyan başarısız Llama/tek-repair koşusu ayrı raporlandı.
Canlı cloud/Ollama kabulü yapılmadı. Genel role/benchmark router'ı, model indirme
ve mid-task/native recovery genişlemesi ayrı iştir; aşağıdaki tarihsel dilimler
kendi kapsamlarını korur.

**2026-11-11 açıklama tutarlılığı:** [Kanıta bağlı ana açıklama ve prose denetimi](NARRATIVE-CONSISTENCY.md)
eklendi. Ham model yorumu korunur; 15/18 çelişkisi ve kanıtsız motor kusuru
atıfları audit'e bağlanır. İnceleme admission'ı resume için sabitlenir. Model
kalite olayları mevcut yerel/bulut adapterleri için eskalasyon sinyali üretir;
otomatik kalite router'ı/model indirme hâlâ ayrı iştir.
Son doğrulama: 785/785 Linux testi, üç gerçek model/Ghidra/anlatı koşusu ve
narrative-checkpoint sonrası tekrarsız resume. Alternatif yerel model de ayrı
run'da denendi; hatalı yanıtı doğrulanmış açıklamaya alınmadı.

**2026-11-11 bağımsız iddia doğrulama:** [ELF input/return claim validator](CLAIM-VALIDATION.md)
eklendi. Son kaynakla 759/759 test; gerçek model/Ghidra/objdump ile üç ELF,
15→18 karşı örneği ve tekrarsız receipt recovery doğrulandı. Bu sınırlı bir
statik integer/ABI alt kümesidir; genel prose, PE/diğer mimariler ve bütün
fonksiyon eşdeğerliği doğrulanmış sayılmaz. Modelin kalan hatalı açıklaması raporlandı.

**2026-11-11 karar düzeltme:** [Sınırlı geçersiz karar yeniden üretimi](DECISION-REPAIR.md)
mevcut `agent.decision`/RunCoordinator checkpoint ve bütçelerine eklendi.
739/739 Linux test, üç gerçek yerel model/Ghidra pipeline'ı ve tekrarsız
SIGKILL/resume doğrulandı. Loop model hesabındaki 15/18 hatası açıkça kaydedildi;
genel iddia doğrulama hâlâ eksiktir ve `goal_verified=false` korunur.
Aşağıdaki eski aşama kayıtları tarihsel kapsamlarını korur.

**2026-11-03 W3-A:** [Windows SCM → IDA MCP read ve recovery](WINDOWS-LAB-W3A.md)
ayrı sürümlü test profillerinde doğrulandı. Kalıcı W2b-B çifti korundu. W3-B'de
ilk CLI kanıtı için TShark offline ve typed pcap kabulü, ardından Windows
stdio/Job ve diğer tool adaptörleri; üretim migration ayrı bakım işidir.

**2026-11-03 güncel dilim:** [W2b-B gerçek Windows SCM servisleri](WINDOWS-LAB-W2BB.md)
uygulandı: ayrı virtual-account Control/Executor, Session 0, private runtime,
readiness/drain/recovery ve SSH'den bağımsız receipts doğrulandı. Reboot/gerçek
interaktif logoff/güç kesintisi denenmedi. Sonraki W3; mevcut IDA MCP read
adapter'ını service authority/provenance ile bağlamak, ardından gerçek Windows
native/stdio araçlarını ayrı capability testleriyle açmaktır. Aşağıdaki aşama
kayıtları kendi tarihsel kapsamlarını korur.

2026-10-30. Kod tabanı `feat/local-orchestration-core`, `c19792e`.
[Mevcut mimari ve kanıt sınırları](ARCHITECTURE-CURRENT.md) bu planın dayanağıdır.
**2026-11-02 güncellemesi:** P1'in ilk yerel dilimi uygulandı:
kalıcı operation/task/attempt/receipt/checkpoint, bounded statik/ajan resume ve
operator authority. [Uygulama ve test sınırları](DURABLE-TASKS.md).
P2a'nın ilk opt-in dilimi de uygulandı: bağımsız POSIX Lab Worker, authenticated
operation ledger/lease, durable native receipt ve atomik evidence import.
[Gerçek LM Studio/IDA/Ghidra kesinti doğrulaması](LAB-WORKER-LIVE.md).
Tamamlanan receipt kurtarılır; receipt'siz execution-owner ölümü hâlâ `unknown` kalır.
Sonraki dilimde [control/executor ayrımı](WORKER-CRASH-RECOVERY.md) eklendi:
control kaybında aynı executor işi tamamlayabilir; executor'ın kendisi kaybolursa
receipt'siz `unknown` kuralı korunur.
Kalıcı Windows servisleri, genel yönetim handler'ları, dağıtık kaynak broker'ı,
upgrade migration ve uzun soak eksiktir. P2/P3'ün kalan bileşenleri öneridir.

**717fd3d sonrası plan (uygulanmadı):** P2a/Windows sırası
[Windows Lab Manager mimarisinde](WINDOWS-LAB-ARCHITECTURE.md) W1–W5 olarak
ayrıntılandırıldı. Önce [W1 salt okunur SSH registry/inventory](WINDOWS-LAB-PHASE1.md),
sonra platform seam'leri ve native executor service; ilk gerçek araç IDA,
varsa ikinci CLI TShark offline. Admin/GUI daha sonra somut ihtiyaca göre.
VM116 normal internetli lab olarak kalır; büyük yeni VM/FLARE kurulumu varsayılan
çözüm değildir. Aşağıdaki ilk öncelik tablosu başlangıç tarihinin gerekçesidir.

**ab5ca70 sonrası W1 uygulandı:** [salt okunur metadata inventory + durable
rapor/resume](WINDOWS-LAB-W1.md). PowerShell 5.1, direct endpoint/pinned SSH,
metadata durumları ve TTL/resume gerçek Windows'ta doğrulandı. Windows-native
service/executor, runtime smoke, admin ve GUI hâlâ W2–W5 işleridir.

**dadcb3f sonrası W2a uygulandı:** [platform sözleşmeleri ve doğrulama](PLATFORM-W2A.md).
Linux process/storage/secret/IPC/lifecycle mekanizmaları backend'e taşındı;
Windows'ta gerçek import smoke geçti. Windows runtime backend'i unavailable
kalır. Sonraki adım W2b: Windows ACL/lock/durability, HANDLE/Job ownership,
private IPC ve ayrı control/executor servisleri; ardından W3 runtime tool smoke.

**7ff8fe6 sonrası W2b-A uygulandı:** [Windows-native foreground backend ve Worker](WINDOWS-LAB-W2BA.md).
NTFS/ACL/LockFileEx, HANDLE/boot/Job, named pipes, normal CLI'de approved-input
hash işlemi ve gerçek control/executor/SSH recovery doğrulandı. SCM kurulum ve
reboot/session 0/service SID çalışmaları **W2b-B**; Windows tool portları ve
stdio MCP hâlâ ayrı, kapalı yeteneklerdir. Yeni yayın/deployment yapılmadı.

## Ana hedef

REA; kullanıcı hedefini anlayan, gereken araç/ortamı belirleyen, yetkilendirildiği
laboratuvarı hazırlayan, işleri çok ajan/araç/makine arasında dağıtan, deneyler
yapan, başarısız yöntemleri değerlendiren ve bağımsız kanıta dayalı sonuç üreten
otonom tersine mühendislik sistemi olacak. Kullanıcı her rutin alt adımı
tek tek yönetmek zorunda kalmayacak.

EXE/DLL/ELF/APK/installer/firmware ve büyük paketler ortak hedef grafiğinde
temsil edilecek; formatın tanınması ile güvenilir analizinin yapılması ayrı
kabiliyetler olacak. Classic, Semantic, Hybrid ve Auto hedefleri korunur.
Unpacking/devirtualization ile trace temelli semantik yeniden oluşturma ayrı
yöntemlerdir. Yeni yöntem, mevcut Ghidra/IDA/radare2/RetDec ve upstream
debug/analiz servislerinin yeniden yazılmasıyla başlamayacak.

## İlk üç öncelik

| Sıra | Geliştirme | Teknik gerekçe | Bağımlılık |
|---|---|---|---|
| **1** | **Kalıcı görev çekirdeği + operasyon/izin sözleşmesi** | Uzun görev, restart ve uzaktaki yan etkileri güvenilir yönetmenin temeli bugün yok. Önce görev kimliği, sahiplik, idempotency ve bütçe kalıcı olmalı | Mevcut Master/Context/EvidenceStore ve native adapterler; yeni VM gerekmez |
| **2** | **Genel Lab Manager + Windows operasyonları + Faz 3B guest trace** | IDA dışındaki laboratuvar araçlarına ve gerçek dinamik kanıta geçişi açar. Birden çok REA kurulumunun aynı lab'ı güvenle paylaşmasını sağlar | P1'in task/operation kayıtları; P2a registry/broker. P2b için ayrı güvenli guest/collector ve sağlayıcı erişimi gerekir |
| **3** | **Ölçüme dayalı, rol ve kapasite bilen Model Router** | Şu an tek adapter tüm rolleri taşıyor; fallback kalite/zorluk/maliyet seçimi değil. Model ve GPU kaynaklarını çakıştırmadan kullanmak gerekir | P1 ölçüm/bütçe kaydı + P2a kaynak envanteri/lease; P2b trace bitmeden politika/bench geliştirilebilir |

Önce P1'in küçük dilimi tamamlanır. P2a'nın read-only bölümü için mevcut
Windows statik lab kullanılabilir. Güvenli guest veya Proxmox API hazır değilse
P2b canlı test bekler; mevcut VM'ler değiştirilerek engel aşılmaz. P3'ün ölçüm
ve seçim politikası bu bekleme sırasında ilerleyebilir.

### 1 — Kalıcı görev çekirdeği ve tek operasyon kaydı

**Kapsam:** mevcut scheduler'ın çevresine additive bir TaskStore/RunCoordinator
eklemek. Python callback'lerini pickle etmek yerine sürümlü `operation_id` ve
doğrulanmış parametreleri kaydetmek; mevcut handler'lar registry'den çözülür.
Mevcut `Task`/Master çalışma mantığı ince adapterle tekrar kullanılmalı.

Önerilen kayıtlar: runs, tasks, attempts, resource reservations, budget ledger.
EvidenceStore ayrı append-only kanıt sahibi olarak kalır. OperationRegistry;
parametre şeması, engine/capability, izin/yan etki sınıfı, kaynak kilidi,
timeout/iptal, idempotency ve doğrulama kuralının tek sahibi olur. Mevcut schema,
policy ve engine map'leri bu kayıttan kademeli türetilir.

Görev yaşamı `planned → ready → claimed → running → completed/failed/unknown`
olarak kalıcıdır. Side effect tamamlanması belirsizse `unknown` korunur; yeni
process'in başlaması önceki işlemi otomatik tekrar etme izni değildir.
Read-only ve kimliği doğrulanmış işler güvenli resume adaylarıdır; install,
VM kontrolü, injection ve konuk yürütmesi receipt/reconciliation gerektirir.
Genel “exactly once” garantisi verilmez.

Saatler süren iş, bounded alt görevler halinde yürür. Yeni process aynı işin
harcanmış token/çağrı/maliyet/süre kotasını sıfırlamaz. Mevcut güvenli alt görev
limitleri korunur; job bütçesi yalnız kapsamı ve gerekçesi kayıtlı değişiklikle
yenilenir. P1'in ilk sürümü tek koordinatör/aynı DB sınırında kalabilir;
makineler arası lease P2a broker'ının sorumluluğudur.

**Net başarı kriterleri:**

- İki mevcut statik görev aynı sonuç/kanıt zinciriyle yeni registry üzerinden
  çalışır; eski CLI/GUI ve 283 test korunur.
- Koordinatör, claim öncesi ve sonuç alındıktan sonra journal commit'inden önce
  kesilir. Yeniden başlatmada tamamlanmış işler tekrarlanmaz; belirsiz işlem
  doğrulanmadan yeniden çalışmaz. Kullanıcıya hangi adımın beklediği gösterilir.
- İki yerel worker aynı görevi aynı anda sahiplenemez; süresi dolmuş sahip
  geç sonuçla yeni attempt'i tamamlayamaz.
- Target hash veya araç/config kimliği değişince eski sonuç geçerliymiş gibi
  kullanılmaz. Quarantine otomatik temizlenmez.
- Byte/token/attempt harcaması restart'tan sonra korunur. Aynı başarısız yöntem
  aynı koşulda sınırsız tekrar edilmez; yeniden denemenin nedeni kaydedilir.

İlk dilimde remote admin veya yeni model sağlayıcısı eklenmesi gerekmez.
Ardından index/pagination ve statik çıktıların ArtifactStore referansına
taşınması eklenir. Upstream Evidence ID'leri ayrı namespace ile korunur;
cross-run öğrenme için doğrulanmış source-ref/import tasarlanır, mevcut parent
izolasyonu kaldırılmaz.

### 2 — Ortak Lab Manager, Windows kapsamı ve gerçek guest trace

**P2a — registry, kimlik ve kontrollü genel yönetim.** MachineProfile;
kalıcı machine/lab UUID'si, OS/ISA, kaynak kapasitesi, tool/capability manifest'i,
credential referansı ve güven/izin profilini taşır. IP yalnız değişebilir
bağlantı konumudur. Hiçbir profil otomatik VM 116'ya veya tek REA kurulumuna
bağlanmaz. Fiziksel/uzak worker da aynı kontratı kullanır; hypervisor şart değildir.

LabOperationBroker birden çok yetkili REA istemcisini ayırır. SSH tüneli veya
MCP session ID tek başına kaynak/operasyon yetkisi değildir. Kimliği doğrulanmış
kanal, istemciye özel yetkiler ve sunucuda uygulanan lease/fencing gerekir.
IDA/Ghidra native oturum kilitleri broker'a bağlanana kadar korunur. Kayıp
heartbeat işlemin durduğunun kanıtı sayılmaz; eski istemci sonuç/komutları
belirsiz iş üzerinde otomatik yetki kazanmaz.

Windows Lab Manager yalnız IDA wrapper'ı olmayacak. Sürümlü işlemler;
envanter, kapsamlı dosya okuma/aktarma, hash doğrulama, onaylı araç kurulumu,
konfigürasyon, servis ve sahip olunan süreç yönetimini destekleyecek.
Öncelik **API/MCP/SDK → CLI/headless/güvenilir script → gerekirse GUI**.
GUI yalnız diğer yolun kapsamadığı adım için adapter olur; sistemin merkezi
fare otomasyonu değildir.

Mevcut IDA adapteri, Streamable HTTP transportu ve Windows SSH bağlantı yolu
yeniden kullanılabilir. Ancak IDA `execute_python` genel admin/RCE kapısı
yapılmaz. Windows yönetim handler'ları ayrı broker/agent/runner sınırında,
kimliği ve parametreleri doğrulanmış operasyonlar olarak yürür. Yeni kurulum
isteği ad/URL'den kör çalıştırılmaz; paket kimliği, kaynak/hash/imza, sürüm,
bağımlılık ve geri alma/health sonucu kaydedilir. IDA lisansı/kurulu decompiler
kapsamı capability manifest'inde açık olmalı; “IDA var” tüm ISA'ların hazır
olduğu anlamına gelmez.

**Rutin yetki:** operatör görev için machine/dosya/servis/paket ve kaynak
kapsamını önceden verir. Bu kapsamdaki envanter, doğrulanmış kurulum, geçici
dosya ve sahip olunan süreç adımları her seferinde kullanıcı onayı istemez.
Silme, kalıcı yıkıcı değişiklik, izin/kimlik değişikliği veya gerçek sistemleri
etkileyen kapsam genişlemesi ayrı policy sınıfıdır. Dry-run/değişiklik planı
ve receipt üretilir; gerekiyorsa onay somut plan hazırlandıktan sonra alınır.
Genel yönetim yetkisi, kullanıcıdan gelen bilinmeyen executable'ı normal lab'da
çalıştırma yetkisine otomatik dönüşmez. Trusted tool ile analysis subject ayrılır.

**P2a başarı kriterleri:**

- İki farklı REA istemcisi aynı Windows lab'a kendi kimliğiyle bağlanır;
  yetkisiz istemci/yanlış machine/folder reddedilir. IP değişimi yeni machine
  kimliği yaratmaz; farklı machine aynı IP'yi alınca eski yetki devralınmaz.
- Mevcut IDA read-only analizi ile Windows env/tool envanteri ve izinli geçici
  klasörde hash kontrollü transfer gerçek test edilir; kullanıcı DB'si/başka
  süreçler değiştirilmez. Envanter sonucu kurulu olma/çalışma/lisans/sağlık
  durumlarını ayırır.
- Envanterde doğrulanmış IDA dışı bir araç için programatik adapter seçilir
  (örneğin x64dbg veya Procmon). Bilinen örnek üzerinde bounded işlem ve çıktı
  toplama gerçek kanıtla sınanır; araç/API yoksa eksik olarak raporlanır.
- Aynı native oturuma iki job çakışamaz; bağımsız tool işleri paralel olabilir.
  Kopmada sahip olunan işlemler reconcile edilir; IDA GUI öldürülmez.

**P2b — Faz 3B'nin somut tamamlanması.** Lab Manager'dan ayrı disposable profil
için somut GuestChannel gerekir. Uygun sağlayıcıya göre ağsız guest-control /
guest-agent kanalı; bilinen image, collector build kimliği, kaynak/binary
manifest'i ve temiz baseline hazırlanır. Mevcut VM'ler otomatik dönüştürülmez.
Proxmox mevcut HTTPS/scoped token/env/private secret modelini korur; root SSH
bağımlılığı oluşturulmaz. VMware bağımsız kalır.
Mevcut provider'ların `disposable_vms` listesi normal lab yönetim yetkisi
yerine kullanılmaz; VM 116 kontrol açmak için bu listeye eklenmez. Ortak
transport/envanter yeniden kullanılır; normal lab kontrolü ayrı yetki sahibidir.

**P2b başarı kriterleri:** ayrı Linux test konuğunda gerçek start → NIC'siz
izolasyon doğrulama → bilinen C'den derlenmiş ELF aktarımı → bounded yürütme →
gerçek process/file/syscall trace → `rea.trace/1` + SHA256 artefakt + SQLite →
ajan incelemesi → stop/restore/baseline doğrulama. İptal ve collector hatasında
süreç temizliği, cleanup belirsizliğinde quarantine gerçek test edilmeli.
Toplanmayan registry/API/memory kategorileri `unavailable` kalır. Mock başarı,
bu canlı kabul kapısını kapatmaz.

Windows ETW/Procmon/debugger collector'ları sonraki küçük dilimdir. Upstream
GDB/Frida/PCAP servisleri, konuk ve yetki bağlamını taşıyan adapterle bağlanır;
genel console/script araçları host model allowlist'ine topluca açılmaz.

### 3 — Akıllı Model Router ve bağımsız Validator

Transportlar korunur: LocalModelAdapter + mevcut ChatGPTModelAdapter.
ModelProfile, CapabilityRegistry ve ölçüm deposu eklenir: gerçek model
kimliği/digest/family, görev türü bazında doğrulanmış başarı, context/tool/JSON
testi, gecikme, token/queue, maliyet/kota ve RAM/VRAM gereksinimleri.
İlan edilen maksimum context gözlenmiş sınır gibi kullanılamaz; profilin sürümü
ve güncelliği izlenir. Aynı model adı aynı ağırlık veya bağımsız aile demek değildir.

Seçim sırası: yetki/veri politikası + gerekli yetenek/kalite tabanı → uygun
kapasite/sağlık/kota → gecikme/maliyet değerlendirmesi → gerekçeli atama.
Basit deterministic envanter işi LLM gerektirmez. Yerel model tercihi korunur;
zor görevde yetersiz model yalnız ucuz diye seçilmez. Uygun model yoksa açık
eksik/ertelenmiş görev döner. Kalite metriği yalnız Critic'in kendi `sufficient`
demesi değil, bilinen örnek/oracle ve bağımsız doğrulama sonucudur.

Roller sabit model isimlerine bağlı olmaz. Planlayıcı/analist aynı modeli
paylaşabilir; bağımsız Validator gerektiğinde farklı araç/oracle veya
doğrulanmış farklı aile kullanır. Farklı aile yorumu da tek başına davranış
eşdeğerliği ispatı değildir. GPU/model instance lease'i aktif başka işin
modelinin boşaltılmasını engeller. GUI ModelControlWorker'ın “diğer modelleri
boşalt” davranışı otomatik router'a doğrudan bağlanmaz; HTTP ayrıştırma ve
durum doğrulaması Qt'siz, sahiplik bilen katmanda tekrar kullanılır.

Cloud yalnız açıkça yapılandırılmış mevcut transport ve hedefe özel data policy
üzerinden seçilir. OAuth ve API key ayrı authority türleri kalır. Yeni genel
API sağlayıcısı ayrıca adapter/auth/policy testi gerektirir; abonelik erişimi
genel API anahtarı sayılmaz. `CloudConsent.project` yeni karar/operasyon
metadata alanlarını yetkili biçimde taşıyacak şekilde testlerle genişletilmeli;
kanıt içeriği izni kendiliğinden genişlememeli.
Veri çıkışı denetimi yalnız evidence excerpt'lerini değil system mesajını,
şemayı ve gelecekteki machine/capability metadata'sını da kapsamalı.

**Net başarı kriterleri:**

- Aynı bilinen corpus üzerinde yapılandırılmış yerel modeller karşılaştırılır;
  kalite/latency/context sonuçları gerçek model kimliğiyle saklanır.
- Basit iş deterministic/uygun yerel yol; zor görev yeterli yetenekli model
  alır. Karar gerekçesi ve elenen adaylar kayıtlıdır; yalnız fiyat sıralaması yoktur.
- İzin yokken cloud'a istek/veri çıkmaz. Açık izinli zorlu görev mevcut OAuth
  transportunu kullanabilir; bütçe/kota/bağlantı hatası kayıtlı fallback üretir.
- Aynı modelin Critic rolünde tekrarı “bağımsız doğrulandı” işaretini oluşturmaz.
- İki job kapasiteyi aşamaz, birbirinin modelini boşaltamaz; toplam kuyruk,
  token/maliyet ve iptal davranışı uçtan uca ölçülür. Tahmin ile ölçüm ayrılır.

## İlk üçten sonraki dilimler

| Dilim | Ön koşul | Test edilebilir çıktı |
|---|---|---|
| Hedef/paket grafiği | P1 TaskSpec + mevcut REA format servisleri | APK/installer/firmware/iç içe paketleri child hash, kota ve mimari/OS gereksinimleriyle ayır; format başına bilinen fixture ve “desteklenmiyor” yolu |
| Kaynaklı araştırma ve toolchain planner | P1 operasyon yetkisi + P3 yetenek profilleri | URL/tarih/içerik hash'i ve güven/kanıt sınıfıyla kaynaklı araştırma; bulgu hipotez, internet metni komut değil. Yeni yöntem önce bilinen örnekte test edilir |
| Klasik debug/unpacking/deobfuscation/devirtualization | P2 gerçek guest/araç adapterleri | Koruyucuya/ISA'ya özel yöntem, aşama ve coverage; gerçek unpacked artefakt hash'i ve bağımsız inceleme. Genel otomatik çözüm iddiası yok |
| Semantik yeniden oluşturma | P2b gerçek trace + bağımsız oracle | Sürümlü trace'ten kapsamı belirli davranış modeli, aday kod artefaktı, konukta bounded derleme/test. Eğitim/verifikasyon girdileri ayrı; kapsam dışı eşdeğerlik unknown |
| Hybrid / Auto analizi | Classic ve Semantic sonuç kontratları | Görev gereksinimine göre iki yaklaşımın birlikte planlanması; native “Hybrid model router” adıyla karıştırılmaz |
| VirtualBox | Provider kontratı ve en az bir mevcut backend'de gerçek lifecycle | Ayrı adapter, snapshot/isolation/cleanup parity; gerçek benign capture kanıtı. Var olduğu önceden ilan edilmez |
| Simüle ağ / kontrollü internet | P2 guest + ayrı network policy sürümü | NIC'siz v1 korunur; sahte servis ağı ve egress kontrollü gerçek internet ayrı profiller, izin/rota/log/cleanup testleri. Normal lab interneti kapatılmaz |
| Uzun vadeli deneyim / strateji hafızası | P1 kimlik, P3 değerlendirme | Başarısız yöntem + koşullar + maliyet + doğrulama; eski sürüm/hedefteki deneyim yeni hedefe otomatik gerçek sayılmaz |
| Birleşik masaüstü görev merkezi | Çekirdek kontratlar ve gerçek kabul testleri | Görev/kanıt grafiği, ara rapor, duraklatma/iptal/resume, model/kaynak bütçesi. 0.4.0 sonradan opt-in geçiş; toplu yayın ayrı karar |

## Sınırların sahibi ve teslim disiplini

Yeni MachineProfile/OperationSpec/TaskSpec/ModelProfile sözleşmeleri hedef
tasarımdır. Domain sözleşmesi; sağlayıcı/OS/GUI ayrıntısından bağımsız kalır.
Araç adapteri native oturumun, broker yetki/kaynak sahipliğinin, scheduler
görev bağımlılığının, model router model seçiminin, EvidenceStore kanıtın sahibi
olur. Sandbox Manager disposable lifecycle ve izolasyonun sahibi kalır.

Her küçük dilim önce mock/contract, sonra uygun olduğunda zararsız gerçek
örnek, ardından ilgili regresyonlarla doğrulanır. Kaynakta var, tanılamada
görünüyor, simülasyonda geçti ve gerçek hedefte çalıştı ayrı raporlanır.
Tam kaynak/binary, trace ve karar büyükse artefakta taşınır; ajan bağlamında
pagination/özet kullanılır. Native sonuç, model hipotezi ve validator verdict'i
tek “başarılı” bayrağında birleştirilmez.

Bu plan VM/kurulum/yetki değişikliği için yürütme talimatı değildir; bu turda
hiçbiri uygulanmadı. GitHub/release otomatik yapılmaz. Birkaç doğrulanmış
geliştirmeden sonra, kullanıcıyla belirlenen toplu yayın düzeni korunur.
