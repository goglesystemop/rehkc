# Sınırlı ajan kararı düzeltmesi

11 Kasım 2026. Başlangıç: `e866fbd`, `feat/local-orchestration-core`.
[Kanıt manifesti](DECISION-REPAIR-EVIDENCE.json) gerçek koşuları, SQLite kimliklerini,
test paketlerini, önceki başarısız denemeleri ve artefakt SHA256 değerlerini içerir.

## Davranış ve sözleşme

Mevcut `LlmAnalysis.decide` / `agent.decision`, RunCoordinator, TaskStore ve
EvidenceStore genişletildi. Yeni scheduler, görev yöneticisi veya evidence store yoktur.
Bir mantıksal kararın ilk yanıtı düzeltilebilir şema/JSON/kanıt referansı hatası
nedeniyle reddedilirse, aynı model adapterinden en fazla bir yeniden üretim istenir.
Geçerli bir kararın semantik doğruluğunu artıran genel bir retry mekanizması değildir.

`rea_decision_repair.py` önce yetki genişletme girişimini inceler; sonra şema,
görünür kanıt ID'leri, zorunlu nedensel referanslar ve mevcut action validator'larını
uygular. Bilinmeyen/yetkisiz operasyon, kapsam dışı action, komut içeren procedure,
yasak alanlar ve güvenle kapsamlandırılamayan bozuk action JSON'u düzeltilmez.
Tanınmayan serbest metin de otomatik kurtarılmaz. Düzeltilebilir format için
tanınabilen, güvenlik ihlali içermeyen JSON nesnesi başlangıcı gerekir.

İptal, süre dolması, hedef veya model/transport kimliği değişimi düzeltme başlatmaz.
Geçersiz karar bir `agent_decision` üretmez ve araç dispatch'ine ulaşmaz.
Sistem JSON'u veya referansları kendisi onarmaz; yeni yanıtı model üretir ve aynı
validator tekrar değerlendirir. İkinci geçersiz yanıtta işlem durur.

Düzeltme girdisi ilk kararın immutable evidence/schema snapshot'ını kullanır.
Geri bildirim yalnız güvenilir hata kodu, görünür ve zorunlu kanıt ID'leridir;
reddedilen içerik yeni talimata çevrilmez. Bulut adapterinde yalnız JSON/şema
hatasına typed `ModelOutputError` metadata'sı eklendi. Mevcut OAuth transport,
onay ve excerpt aktarım politikası korunur; bu görevde gerçek bulut çağrısı yapılmadı.

## Kalıcılık, bütçe ve kesinti

Ana görev anahtarı hâlâ `decision/{role}/{position}`. Alt kontrol noktaları aynı
RunCoordinator'ın `decision-response/...` alanında saklanır:

- `input`: immutable bağlam ve şema;
- `issued-initial-{parent_attempt}` / `issued-repair`: gönderim niyeti ve request ID;
- `outcome-0` / `outcome-1`: doğrulama sonucu ve kanıt kimliği.

`RunCoordinator.once(..., charges=...)`, rezervasyonu, request/decision kanıtını
ve checkpoint'i aynı SQLite transaction'ında saklar. TaskStore'un mevcut rezervasyon
mantığı transaction içinden kullanılabilir hale getirildi; başarısız checkpoint
bütçeyi kısmen tüketmez. Dış model çağrısı transaction dışında kalır.

Her ilk çağrı ve düzeltme ayrı model-call/token rezervasyonu tüketir. Önceki
transport retry/bulut fallback için muhafazakâr token rezervasyonu ve adapter
limitleri korunur. Deadline uzatılmaz; belirsiz kullanım iade edilmez. Düzeltme
için bütçe kalmazsa aktarım yapılmadan `blocked` kaydı ve güvenli duruş oluşur.

Kalıcı kanıt türleri: `model_request`, `model_failure` (ilk reddedilen yanıt ve
gerekçe), `model_repair_attempt`, `model_repair_outcome` ve geçerse `agent_decision`.
İlk ret ve düzeltme isteği provenance parent bağlantısıyla ilişkilidir.

Tamamlanmış outcome, parent receipt henüz yazılmadan SIGKILL gelse bile yeniden
kullanılır. Düzeltme gönderilmiş fakat sonucu kalıcı olarak kaydedilmemişse resume
`unknown` üretir; ikinci düzeltme göndermez. Bu, sunucunun yanıtı üretip üretmediğini
bilmediğimiz sınırdır. İlk inference'ın mevcut sınırlı explicit-resume recovery'si
korunur. Native işlemlerin exclusive lease/receipt/unknown kuralları değiştirilmedi.
Önceki kaynak sürümündeki RUN_ID'lerin code pin'i gevşetilmedi.

## Otomatik doğrulama

Başlangıçta **713/713**, son kaynakla **52 pakette 739/739** Linux testi geçti.
26 yeni test; güvenlik/kimlik/iptal/deadline, causal/foreign referanslar, iki ret,
call/token bütçesi, atomik rollback/replay ve bozuk checkpoint'i kapsar.
Dört test gerçek alt süreç SIGKILL kullanır: ilk ret sonrası, kabul edilmiş
düzeltme sonrası, tamamlanmış fixture işleminden sonra ve düzeltme yanıtı beklerken.
Bu dört testte inference ve araç scripted fixture'dır; gerçek LLM/Ghidra kanıtı
olarak sunulmaz. Windows/Procmon adlı Linux paketleri contract testleridir;
VM veya Procmon üzerinde canlı işlem yapılmadı.

Önceki Critic fixture'ları sürekli eksik referans ürettiğinde artık bir yerine iki
ret bekler. Context trimming fixture'ları modeli karar öncesinde yapılandırır;
çalışırken model kimliği değiştirilmez. Eski IDA mock'un string transport'u gerçek
adapter sözleşmesine uygun metadata nesnesi yapıldı; doğrulama gevşetilmedi.

## Gerçek model ve Ghidra kabulü

LM Studio `gemma4-12b`, 16384 bağlam, 1024 output, reasoning off;
`http://127.0.0.1:1234/v1/chat/completions`. Mevcut Ghidra **12.1.4** ve izole
geliştirme motoru kullanıldı. Kaynakları saklanan üç ELF derlendi; çalıştırılmadı.

| Örnek | RUN_ID | Gerçek model çağrısı | Ghidra kanıtı / receipt | Sonuç |
|---|---|---:|---|---|
| arithmetic | `67bcc826446c4d829802eedb109f700a` | 9 | #69 / #71 | pipeline ve iki SIGKILL/resume geçti |
| branch | `9471e6f9634a4f3e8f4a503614b5834b` | 4 | #38 / #40 | pipeline ve tekrarlı resume geçti |
| loop | `d7541ac1ae394a81a9f1e218ff990e32` | 4 | #38 / #40 | pipeline geçti; model hesabı yanlış |

Arithmetic'te ilk **gerçek** model yanıtının referansı test sürücüsü tarafından
transport sonrasında `999999999` yapıldı. Bu kendiliğinden model hatası değildir.
Özgün gerçek yanıt ve kontrollü değiştirilmiş yanıt ayrı korunur. Ret #24,
düzeltme isteği #25, attempt #26, modelin ürettiği geçerli karar #27 ve kabul #28.
Native operasyon bu ret nedeniyle başlatılmadı. Düzeltme sonucu kaydedildikten
sonra worker SIGKILL aldı; aynı RUN_ID yalnız sonraki işleri yaptı. Daha sonra
gerçek Ghidra receipt'i tamamlanınca worker tekrar SIGKILL aldı. Bu testte yalnız
kendi Ghidra havuzu önceden drain edildi; native çağrı sürerken kesinti iddiası yoktur.
Ghidra görevi tek attempt/tek dispatch kaldı; #27 ve #69 değişmedi.

Her üç tamamlanmış run iki kez daha resume edildi: evidence, tasks, attempts,
checkpoints, imports tablo hash'leri, tüketim ve gerçek model/araç dispatch
sayıları değişmedi. Her örnekte bir gerçek Ghidra çağrısı ve doğrulanmış native
cleanup vardır. Arithmetic ilk turda radare2, ikinci turda Ghidra seçti;
radare2 sonucu Ghidra başarısı olarak sayılmadı.

**Semantik sınır:** loop Critic, `checksum(3)` için **15** yazdı. Kaynak ve Ghidra
#38'deki `sum(i + 3, i=0..3)` hesabı **18** eder. Bu yanlış yorum başarı diye
sunulmaz. Critic'in `sufficient` değeri bağımsız doğrulama değildir; üç rapor da
`partial`, `goal_verified=false` kaldı. Arithmetic'teki tüm integer girdileri
kapsayan model hipotezi de overflow/domain analizi olmadan doğrulanmış sayılmaz.
Bu görev karar biçimi ve güvenilir recovery sağlar; bağımsız iddia doğrulama
sonraki ayrı geliştirmedir. [Manuel statik audit](DECISION-REPAIR-EVIDENCE.json)
bu farkı açıkça kaydeder.

## İlk başarısızlıklar ve korunan sınırlar

İlk sandbox baseline'ında yerel socket işlemleri EPERM ile engellendi; uygun
test ortamında tam 713/713 geçti. İlk implementasyondaki nested transaction hatası
atomic reservation ile giderildi. İlk geniş regresyon 736/737'ydi (IDA mock tipi);
sonrasında 737/737, ek negatif kontrollerle final 739/739 geçti. Ek scheduler
negatif kontrolünün ilk arbitrary-byte fixture'ı bootstrap'ta kaldı; inert ELF
başlığıyla düzeltilmiş 26/26 ve geniş paket sonucu ayrıdır.

İlk canlı sürücünün raporlamasında `task`/`id` sütun hatası vardı; düzeltildi ve
aynı `ddd92cc78bc44d5cbf0ccc9afd1486f1` run'ından devam edildi. O profilin ayrı
`GHIDRA_INSTALL_DIR` değişkeni eksikti; Ghidra unavailable, radare2 sonucu ve
partial rapor korundu, Ghidra kabulü sayılmadı. Mevcut kurulum yolu açıkça seçilen
yeni `live-configured` profili yukarıdaki gerçek kanıtları üretti.

0.4.0 veri/config içeriği, izinleri ve symlink'leri **104.562 girdide değişmedi**.
Proxmox/VM/snapshot/ağ, SSH/IDA servisleri ve Procmon değiştirilmedi. LM Studio
çalışır kaldı; test-owned Ghidra süreçleri pozitif cleanup ile kapandı. Push/release yok.

## Tekrar çalıştırma

Geliştirme Python ortamında:

```bash
python3 -B tests/test_decision_repair.py
python3 -B tests/decision_repair_live.py \
  --work /absolute/new-private-test-directory \
  --engine /absolute/development/rea-engine \
  --ghidra-install /absolute/existing/ghidra \
  --model gemma4-12b
```

Model ve yol adları örnektir; çekirdek belirli modele bağlı değildir. Live sürücü
yalnız bilinen kaynaklı ELF'leri statik analiz eder, kendine ait REA worker'ını keser
ve aynı kaynak/config ile resume eder. Sürücü kesintisi sonrası `--continue-existing`
ile aynı kayıtlar korunabilir. Yeni prod kurulumu veya GUI kabulü bu dilimin kapsamı değildir.
