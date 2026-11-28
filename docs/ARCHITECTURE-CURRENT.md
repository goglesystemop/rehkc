# REA / REHKC — güncel mimari ve hedef farkı

## 31a7ac3 sonrası — W3-A Windows service IDA read yolu

[W3-A](WINDOWS-LAB-W3A.md), ayrı `ida-read-v1` SCM test profillerinde mevcut
IDA read sözleşmelerini Windows Executor'a bağlar. Seçili W1 kaydı üzerinden
pinned SSH relay, mevcut HMAC/fence, native receipt ve SQLite evidence import
korunur. Gerçek Gemma4 kararları ve kesinti sonrası receipt recovery ayrı
kanıtlarla raporlanır. Kalıcı W2b-B servisleri hash-only kalır; üretim migration,
Windows stdio/CLI ve genel çok makine seçimi bu dilimde açılmaz.

## ab99e45 sonrası — W2b-B gerçek Windows SCM servisleri

[W2b-B](WINDOWS-LAB-W2BB.md), mevcut Control/executor çekirdeğine iki bağımsız
SCM own-process servisi ekler. Farklı virtual-account SID'leri, dar DACL/pipe,
Session 0, source-pinned private runtime, bounded drain ve receipt/unknown
recovery gerçek Windows'ta doğrulandı. Kalıcı REA çiftinin production registry'si
yalnız `lab.file.sha256`; Windows analiz araçları ve stdio MCP W3 işidir.
Reboot, gerçek interaktif logoff ve güç kaybı denenmedi. 0.4.0 değiştirilmedi.
Güncel sonuçlar ve kaynak pin'leri [kanıt manifestindedir](WINDOWS-LAB-W2BB-EVIDENCE.json).
Aşağıdaki bölümler tarihsel kapsamlarını korur.

## 7ff8fe6 sonrası — W2b-A gerçek Windows foreground Worker

[W2b-A](WINDOWS-LAB-W2BA.md): gerçek NTFS/DACL/LockFileEx, HANDLE/boot/Job,
private named pipe ve mevcut durable Worker/executor Windows'ta çalıştı.
Normal ürün CLI'si yalnız approved-input `lab.file.sha256` işlemini sunar;
Windows IDA/Ghidra/static tool veya stdio MCP portu tamamlandı sayılmaz.
469 Linux testine ek 17 gerçek Windows testi ve ikinci SSH session recovery
doğrulandı. Kalıcı SCM servisleri, Session 0 dağıtımı/reboot ve güç kesintisi
dayanıklılığı W2b-B'dedir. Aşağıdaki bölümler tarihsel kapsamlarını korur.

## dadcb3f sonrası — W2a platform sınırları

[W2a uygulaması](PLATFORM-W2A.md), mevcut journal/scheduler/evidence mantığını
koruyarak Linux process ownership, private storage/secret, IPC ve lifecycle
mekanizmalarını lazy backend arkasına taşır. 462 regresyon testi, gerçek Windows
Python import smoke ve gerçek IDA/Ghidra POSIX control recovery doğrulandı.
Windows runtime backend'i bilinçli olarak unavailable; Windows-native Worker,
SCM, ACL/Job/named-pipe ve Windows native tool execution hâlâ W2b işidir.
Aşağıdaki bölümler kendi tarihsel commit kapsamını korur.

## ab5ca70 sonrası — W1 metadata Lab Manager

[W1 uygulaması](WINDOWS-LAB-W1.md) yalnız profile/catalog metadata keşfi yapar;
direct endpoint veya alias ile existing pinned SSH, fixed PowerShell 5.1,
durable inventory/resume ve separate TTL view vardır. 439 test ve gerçek
Windows metadata/TTL kayıtları doğrulandı. Windows-native Worker/servisler,
genel admin/GUI ve runtime smoke henüz eklenmedi. Aşağıdaki audit/plan bölümleri
kendi tarihsel commit kapsamını korur.

## 2026-11-02 — 717fd3d üzerine Windows Lab Manager planı

Kalıcı görev, native receipt ve bağımsız executor artık mevcut;
[gerçek Worker crash doğrulaması](WORKER-CRASH-RECOVERY.md) 397-test baseline'ını
ve canlı kanıt sınırını açıklar. Windows-native backend/genel Lab Manager hâlâ
uygulanmadı. [Windows mimari planı](WINDOWS-LAB-ARCHITECTURE.md),
[araç matrisi](WINDOWS-LAB-TOOLS.md) ve [W1 teknik işi](WINDOWS-LAB-PHASE1.md)
bu aşamanın güncel envanterini ve uygulama sırasını verir. Bu tur yalnız belge
değişti; aşağıdaki tarihsel baseline bölümleri yeni yetenek iddiası değildir.

## 2026-11-02 — P1 ilk uygulama durumu

`c19792e` denetimi üzerine opt-in **RunCoordinator + TaskStore + OperationRegistry /
Authority** eklendi. Mevcut Master scheduler ve EvidenceStore kullanılır; aynı
SQLite'ta kalıcı görev/attempt/receipt/checkpoint/bütçe/yerel kaynak rezervasyonu
vardır. Statik uzmanlar ve Planning/Analysis/Critic akışı `--durable` / `--resume`
ile açılır. Tamamlanan işler receipt'ten okunur; belirsiz native/VM yan etkisi
otomatik tekrarlanmaz. Genel Lab Manager, dağıtık broker ve semantik yürütme
henüz tamamlanmadı. Uygulama, kullanım ve doğrulama sınırları:
[DURABLE-TASKS.md](DURABLE-TASKS.md).

**Aşağıdaki bölüm c19792e denetiminin tarihsel baseline kaydıdır.** Buradaki
“kalıcı görev yok/RAM'de” tespitleri eski varsayılan yol ve o commit için geçerlidir;
bu turdaki opt-in genişletmenin yokluğu anlamına gelmez. Evidence manifest'i de
o denetimdeki kaynak/artefakt hash'lerini temsil eder; yeni kodun manifest'i değildir.

## Mimari denetim baseline'ı

Denetim: 2026-10-30. Dal `feat/local-orchestration-core`, incelenen HEAD
`c19792e`. Başlangıç çalışma ağacı temizdi. Bu tur yalnız belge/kanıt envanteri
hazırlandı; uygulama, kurulu 0.4.0, VM, ağ, snapshot veya çalışan IDA MCP üzerinde
işlem yapılmadı. GitHub push/release yok.

**Bugünkü sonuç:** gerçek model kararlarıyla çalışan, kanıt paylaşan ve sınırlı
yeniden planlama yapan bir statik analiz çekirdeği var. Genel laboratuvarı
yöneten, saatlerce kalıcı görev sürdüren ve canlı izlerden eşdeğer kod üreten
nihai sistem henüz yok. Yol haritası: [ROADMAP.md](ROADMAP.md).

## Kapsam ve doğrulama seviyeleri

- **Canlı kanıt:** önceki gerçek model/araç koşumunun kayıtları incelendi.
- **Kod + otomatik test:** uygulama ve sözleşme/simülasyon testleri var; bu,
  gerçek VM veya tüm native backend'ler üzerinde başarı anlamına gelmez.
- **Upstream kaynak:** sabitlenmiş REA kaynaklarında var; bu dalın ajanlarına
  bağlanmış veya burada canlı denenmiş sayılmaz.
- **Kısmi / eksik:** uçtan uca hedef için açık kalan bölüm ayrıca belirtilir.

Bu tur model, debugger, installer, VM veya ağ testi başlatılmadı. Önceki
`../orchestration-ida-followup/regression.json` ve test log'larında **20 suite,
283 başarılı test** var; bu tur yeniden çalıştırılmış test sayısı değildir.
Son canlı run'ın SQLite'taki 66 kaydının payload SHA256'ları tekrar doğrulandı.
Kaynak/artifact hash envanteri: [ARCHITECTURE-EVIDENCE.json](ARCHITECTURE-EVIDENCE.json).
Yerel `../orchestration-*` artefaktları repo dışındadır; GitHub'a eklenmiş kabul
edilmez. Hash envanteri, canlı koşumun veya imzalı bir doğrulamanın yerine geçmez.

## Üç katmanı ayırmak gerekiyor

1. **Vendor REA motoru:** REA 6.7.0 CLI/MCP, analiz servisleri ve sağlayıcılar.
   `rea_runtime.py` hazır motor/çıkarılmış JS bütünlüğünü doğrular. İncelenen
   companion kaynak commit'i `8cfb213bf41fca5aacd0452ae4696cd2648b709a`;
   sabitleme `packaging/doctor-runtime-spec.json` içindedir. Kaynağı incelemek,
   binary'nin kaynaktan yeniden üretildiği veya her aracın çalıştığı kanıtı değildir.
2. **REHKC 0.4.0 masaüstü:** Qt GUI, yerel/cloud Copilot, seçili kod/fonksiyon,
   oturum kaydı, dışa aktarma, kurucu, yönetilen motorlar ve cache. Kurulu sürüm
   geliştirme dalının yeni orkestrasyon koduna geçirilmedi.
3. **Bu dalın deneysel çekirdeği:** Python scheduler, SQLite EvidenceStore,
   LLM rolleri, model adapterleri, kontrollü AgentTools, IDA MCP ve Sandbox Manager.
   Opt-in CLI/programatik bağlantı mevcut; normal GUI'de tek birleştirilmiş
   görev merkezi henüz yok.

```mermaid
flowchart TD
    Desktop["0.4.0 Qt / mevcut Copilot"] --> Selected["SelectedTargetTools / cache / alternatifler"]
    CLI["Deneysel CLI"] --> Loop["Planning / Analysis / Critic"]
    Loop --> Models["LocalModelAdapter / izinli OAuth fallback"]
    Loop --> Scheduler["MasterOrchestrator: yerel DAG / kaynak anahtarları"]
    Scheduler --> Tools["AgentTools izinli işlemler"]
    Tools --> Static["Python statik / radare2 / RetDec"]
    Tools --> Ghidra["Ghidra stdio MCP / exclusive lease"]
    Selected --> Ghidra
    Tools --> IDA["Resmi IDA Streamable HTTP / yerel lease"]
    IDA --> Windows["Windows statik laboratuvarı / mevcut tünel"]
    Scheduler --> Evidence[("SQLite kanıtları")]
    Tools --> Evidence
    Tools --> Sandbox["Opt-in Sandbox Manager / NIC'siz gate"]
    Sandbox --> Providers["VMware / Proxmox REST adapterleri"]
    Sandbox -. "somut kanal eksik" .-> Guest["GuestChannel sözleşmesi"]
    Guest -.-> Trace["rea.trace/1 + SHA256 artefaktlar"]
    Trace -.-> Evidence
```

Kesik guest çizgileri gerçek trace toplandığını göstermez. `HybridModelAdapter`
model taşıması seçimidir; Classic + Semantic **Hybrid analiz** ile aynı özellik
değildir.

## Kaynak ve yetenek haritası

| Bileşen | Kaynak / mevcut sorumluluk | Doğrulama ve açık sınır |
|---|---|---|
| Master / scheduler | [rea_orchestrator.py](../app/rea_orchestrator.py), `Task`, `Context`, `MasterOrchestrator` | Yerel 2–4 thread, görev bağımlılıkları/kaynak anahtarları; 16 görev/plan. Dağıtık worker, kalıcı görev kuyruğu veya agent factory yok |
| Ortak kanıt | Aynı dosyada `EvidenceStore` | Private SQLite, run/target ayrımı, parent bağları, payload SHA256. Görev çalıştırma durumu yeniden yüklenmiyor; cross-run otomatik öğrenme yok |
| Deterministik uzman/Validator | [rea_orchestration.py](../app/rea_orchestration.py) | Başlık/string uzmanlarının gerçek paralel paylaşımı; hash/byte/offset doğrulaması. Davranış, mimari/entry veya genel eşdeğerlik doğrulaması değildir |
| LLM ajanları / recovery | [rea_llm_orchestration.py](../app/rea_llm_orchestration.py) | Gerçek Planning/Analysis/Critic; schema ve görünür atıf denetimi, iki normal tur + şartlı tek statik takip. Genel amaçlı sınırsız görev ayrıştırma/öğrenme yok |
| Yerel modeller | [rea_model_adapter.py](../app/rea_model_adapter.py) | LM Studio/Ollama, JSON Schema altkümesi, yetenek probları, context/call/output bütçesi, timeout/iptal. Yetenek sonuçları otomatik model seçimine bağlı değil |
| İzinli bulut | [rea_cloud_adapter.py](../app/rea_cloud_adapter.py), [rea_chatgpt.py](../app/rea_chatgpt.py) | Mevcut ChatGPT OAuth/Responses taşıması ve hedefe özel veri izni. Genel API anahtarı veya Codex hesabı dönüşümü değil; gerçek cloud karar testi var |
| Araç sınırı | [rea_agent_tools.py](../app/rea_agent_tools.py) | 7 temel statik işlem; opt-in 4 IDA, kayıtlı profil varsa 2 sandbox işlemi. Model keyfî shell/Python üretemez; genel Lab Manager değildir |
| Statik inceleme / cache | [rea_analysis.py](../app/rea_analysis.py), [rea_static_tools.py](../app/rea_static_tools.py) | PE/ELF ön inceleme, strings, packer göstergeleri, radare2/RetDec; başarılı gözlem cache'i. Packer göstergesi unpacking başarısı sayılmaz |
| Ghidra | [rea_mcp.py](../app/rea_mcp.py), [rea_analysis_session.py](../app/rea_analysis_session.py), Java bridge | Gerçek decompile, sıcak oturum ve süreç temizliği testleri. Lease korunur; tüm host/REA kurulumları için ortak kaynak broker'ı yok |
| Resmî IDA MCP | [rea_mcp_http.py](../app/rea_mcp_http.py), [rea_ida.py](../app/rea_ida.py) | Gerçek Windows envanter/disassembly/pseudocode/entry-xref. Operatör hash→DB eşlemesi, explicit instance, provenance, belirsizlikte quarantine. XRefer'a özel adapter yok |
| Karşılaştırma | `rea_ida.py::compare_static_findings`, [rea_compare.py](../app/rea_compare.py) | İlki IDA/Ghidra aynı VA kanıt eşlemesi; ikincisi masaüstü binary sürüm farkı. İşlevleri farklı; ortak adres/kanıt sözleşmesi eksik |
| Kurulum/güncelleme | [rehkc_tools.py](../app/rehkc_tools.py), [analysis-tools.json](../app/analysis-tools.json), kurucu | Hash-pinned Linux motor/JDK kurulumu, atomik etkinleştirme, health/smoke, rollback; haftalık sürüm/bağımlılık kontrolü. Keyfî Windows araç provisioning'i veya güncelleme uyumluluğunu otomatik çözme yok |
| Model yaşam döngüsü | [rea_model_control.py](../app/rea_model_control.py), GUI bağlantısı | LM Studio/Ollama load/unload doğrulaması var. Kullanıcı seçimli GUI `load` yolu diğer yüklü modelleri boşaltabilir; çok görevli router bunu aynen çağıramaz |
| Sandbox / sağlayıcı | [rea_sandbox.py](../app/rea_sandbox.py), [rea_sandbox_providers.py](../app/rea_sandbox_providers.py) | İzolasyon/snapshot/ownership/cleanup/dirty lease; VMware ve Proxmox REST. Provider start/stop/restore yolları simülasyonla sınandı; gerçek capture hattı bitmedi |
| Trace / artefakt | [rea_trace.py](../app/rea_trace.py) | `rea.trace/1` kimlik/coverage/sıra doğrulaması; bounded SHA256 store. Somut collector ve semantik rekonstrüksiyon yok; genel statik çıktıların tümü bu store'a taşınmıyor |
| Ürün oturumu / export | `rea_gui.py`, `rea_saved_code.py`, `rea_code_export.py`, `rea_function_picker.py` | Sohbet/kod/MCP geçmişi, recovery ve provenance'lı kod export. Kullanıcı oturumunu açmak, yarım orkestrasyon görevini kaldığı native işlemden sürdürmek değildir |
| Yol / runtime / dağıtım | `rehkc_paths.py`, `rehkc_boot.py`, `rea_runtime.py`, `packaging/` | XDG/özel kökler, taşınabilir kullanıcı kurulumu ve hash-pinned motor/runtime. Paket Linux x86_64 hedeflidir; uzak Windows IDAPython ortamı yerel paket Python'u ile aynı ortam değildir |

### Araç/makine matrisi

| Araç veya altyapı | Bu dalda doğrulanan durum |
|---|---|
| Ghidra / radare2 / RetDec | Gerçek bilinen C→ELF statik analiz; Ghidra/RetDec için `(3,7)` affine ifade kontrolü. Genel yazılım eşdeğerliği sayılmaz |
| IDA / Hex-Rays | Gerçek Windows MCP ve ajan döngüsü; mevcut GUI ödünç alınır. Fresh headless worker yaşam döngüsü yalnız mock test kapsamındadır |
| XRefer | Kurulu sürüm kullanıcı envanterinde bildirilmiş; yeni scheduler'a özel kullanımı doğrulanmadı |
| GDB / Frida | Pinned upstream'de manager, servis, CLI/MCP kayıt kodu var; Frida remote bağlantı tipi de var. Yeni Python AgentTools'a bağlanmadı; burada gerçek debug/instrumentation doğrulanmadı |
| Wireshark / TShark | Upstream PCAP provider/servisleri ve REHKC sürüm keşfi var. Yeni scheduler'da capture/PCAP işlemi yok; disposable guest trafik toplama testi yok |
| x64dbg / x32dbg / Procmon / Process Explorer / dumpcap / angr / FLARE-VM | İncelenen Python ve pinned upstream production kaynaklarında bu adlarla adapter bulunmadı. Windows'ta kurulu olup olmadıkları bu tur sorgulanmadı; “kurulu değil” sonucu çıkarılmadı |
| VMware Workstation | Önceki Faz 3A'da 9 VMX, snapshot ve mutasyonsuz ret gerçek test edildi. `vmrun list` yalnız çalışan VM'leri listeler; kapsamlı kapalı VM registry'si değildir. Bugünkü VM durumları yeniden sorgulanmadı |
| Proxmox VE | HTTPS REST, scoped token/env/private secret, UPID izleme kodu var. Bu dalın raporlarında canlı Proxmox API/rollback kanıtı yok; bugünkü erişim durumu bu tur sınanmadı |
| Windows VM 116 | Kullanıcının genel RE laboratuvarı. Gerçek IDA tüneli kanıtı var; VMID eşlemesi kullanıcı envanterinden. Disposable kayıt veya genel Windows yönetim servisi yok; SSH varlığı genel admin testinin yerine geçmez |
| VirtualBox / fiziksel worker | VirtualBox adapteri yok; genel uzak/fiziksel worker kayıt/yerleştirme servisi yok. IDA HTTP ve upstream Frida remote desteği tam çok makineli orkestrasyon değildir |

### Upstream'den yeniden kullanılabilecek fakat canlı hazır sayılmayan alanlar

Companion kaynaklarda `src/application/BinaryTargetResolver.ts` ve
`src/domain/binaryTargetTypes.ts` daha geniş format/mimari sözleşmeleri içerir;
Android, firmware, JavaScript/browser ve managed servisleri de vardır. Bu nedenle
format keşfini baştan çoğaltmak yerine doğrulanmış CLI/MCP sözleşmeleri üzerinden
adapter yazılmalı. APK/installer/firmware hedeflerinin yeni ajan akışında uçtan
uca çalıştığına ilişkin bu dalda kanıt yoktur.

`src/gdb/GdbSessionManager.ts`, `src/frida/FridaInstrumentationManager.ts`,
`src/server/registerGdbTools.ts`, `registerFridaTools.ts`, `src/pcap/PcapProvider.ts`
ve `src/process/` süreç/sahiplik yapıtaşları içerir. Bunların genel, mutasyon
yapabilen MCP araçlarını doğrudan model allowlist'ine açmak yerine konukta
çalışan, yetkisi belirli dar operasyonlara bağlamak gerekir.

`src/application/javascript/JavaScriptSemanticTraceService.ts` mevcut bir
semantik grafiği sorgular. `src/domain/process/processTraceComparison.ts` açık
sonlu trace diliyle karşılaştırır. `ManagedReconstructionService.ts` yeniden
kurma kanıtını içe alır. Bunlar canlı keyfî native izlerden eşdeğer kod üreten
genel Semantic pipeline değildir. Genel otomatik devirtualization bulunmadı.

## Nihai yaşam döngüsüyle karşılaştırma

| Hedef | Durum | Eksik bölüm |
|---|---|---|
| Tür/mimari/OS/koruma/bağımlılık keşfi | Kısmi | Yeni çekirdekte tek dosya ve PE/ELF ağırlığı; paket içi hedef grafiği, tam bağımlılık ve koruma teşhisi yok |
| Eksik ortam/araç tespiti ve kurulumu | Kısmi | Yerel tanılama + sabit Linux katalog var; çok hostlu ihtiyaç çözümleme ve Windows provisioning yok |
| Classic / Auto / Hybrid / Semantic | Kısmi | Classic statik; Auto güvenli Classic seçer. Hybrid analiz kısmi, Semantic reddedilir. Sandbox opt-in eklenmesi bu modları tamamlamadı |
| Çok ajanlı plan ve paralellik | Dar kapsamda tamam | Gerçek roller, ortak kanıt ve bağımsız işler var. Sabit rol/tur/operasyon kataloğu; sınırsız uzman üretimi ve dağıtık DAG yok |
| Recovery ve alternatif strateji | Dar kapsamda tamam | Gerçek LLM replanning + kontrollü takip; run içi tekrar önleme var. Cross-run öğrenme ve kalıcı başarısız yöntem hafızası yok |
| Bulguları birleştirme/çelişki | Kısmi | Kanıt bağlantıları, aynı VA karşılaştırması ve Critic var. RVA/ASLR eşleme, typed claim/conflict ledger ve otomatik bağımsız çözümleme yok |
| Bağımsız doğrulama | Kısmi | Byte/offset ve küçük bilinen örnek oracle'ı var. Aynı Gemma modelinin dört rolde çalışması bağımsız model doğrulaması değildir |
| VM seçimi/hazırlama/restore | Kısmi | Güvenli profile gate ve adapter kodu var. Kapasiteye göre yerleştirme, guest provisioning ve gerçek lifecycle kanıtı eksik |
| Gerçek guest trace / dinamik analiz | Eksik uçtan uca | GuestChannel yalnız Protocol; somut kanal, provision collector ve güvenli test VM'siyle gerçek örnek→trace→restore kanıtı yok |
| Semantik aday kod + doğrulama | Eksik | Trace sözleşmesi hazır; reconstruct/compile/karşılaştırma döngüsü yok |
| Akıllı karma model yönlendirme | Kısmi | Yerel adapterler + açık OAuth fallback var. Rol/zorluk/kalite/maliyet/kota/VRAM bazlı seçim yok |
| Otonom internet araştırması | Eksik | İndirme/update HTTP kodu var; kaynak seçen, kaynaklı bulgu kaydeden ve testle doğrulayan research ajanı yok |
| Saatler süren çalışma ve restart | Eksik | Kanıt kalır; görev durumları/handler'lar/attempt set bellekte. 3600 sn üst sınır, checkpoint/resume ve lease recovery yok |
| Teknik rapor / belirsizlik | Kısmi | Gerçek JSON/evidence, sınırlamalar ve kod export var. Birleşik görev ara/nihai rapor merkezi ve uzun görev ilerleme görünümü yok |
| Rutin genel sistem yönetimi | Eksik | Yerel kurucu/model yönetimi var; hedefe bağlı yetki delegasyonu ve genel Windows/Linux Lab Manager yok |

## Tekrarlar, darboğazlar ve ölçek riskleri

Bunlar kaynak kodundan çıkarılan risklerdir; bu tur performans benchmark'ı veya
üretimde bir arıza yeniden üretimi yapılmadı.

1. **Paralel ürün akışları:** GUI Copilot, yeni LlmAnalysis ve upstream Electra
   farklı döngü/state/transportlara sahip. GUI kanıtı, upstream Evidence ve
   Python SQLite ortak bir typed model değil. Her şeyi bir kerede birleştirmek
   yerine sınırda kimlik/provenance map'i ve ince bir görev cephesi gerekli.
2. **Yetki/operasyon bilgisinin çoğalması:** `OPERATIONS`, IDA/Sandbox listeleri,
   JSON Schema, policy metni, engine map ve resource seçimi ayrı yerlerde.
   Sürüm/yan etki/izin/resource bilgisinin tek kayıt sahibinden türetilmesi gerekir.
3. **Task durumları RAM'de:** `pending/running/states/resources` yerel değişken;
   `Task.handler` Python callable. SQLite event kaydı tek başına bunları
   yeniden oluşturmaz. “Aynı DB'ye yeni run eklemek” resume değildir.
4. **Küçük çalışma sınırları:** tek hedef ≤512 MiB, ≤3600 sn, 128 kanıt/run,
   16 MiB/run. LLM bağlamı ≤16384 yapılandırılır; özet son 10 kayıt ve 850
   karakter excerpt kullanır. Saatler/çok paket hedefi için hiyerarşik işler,
   sayfalama ve kalıcı bütçe muhasebesi gerekir; limitleri topluca açmak çözüm değil.
5. **SQLite okuma maliyeti:** tek connection/RLock, append başına count/toplam
   taraması; read tüm run payload'larını doğrular, sonra özetlenir. Büyük run'da
   indeks/metadata pagination ve artefakt referansı gerekir. Bugünkü 128 kayıt
   sınırında sorun ölçülmüş gibi sunulmuyor.
6. **Kilit kapsamı:** scheduler resource set'i ve model semaforları süreç/yerel
   run kapsamlı. IDA flock aynı private state dizinini paylaşan host süreçleri
   içindir; farklı REA makineleri arasında lease değildir. Sandbox flock da
   aynı artefakt root'una bağlı. Endpoint başına IDA kilidi bağımsız DB'leri
   de sıralar. Mevcut native exclusive kuralları broker gelmeden gevşetilmemeli.
7. **İşbirlikçi iptal / kaynak yönetimi:** thread'i zorla durdurma garantisi yok;
   yalnız güvenilir handler'lar desteklenir. Peer evidence bekleme örneği iki
   producer slot'una dayanır; genel DAG'da bağımlılıklar açık olmalı. RAM/heap
   hesapları ve model lane'leri hostlar arası rezervasyon yapmaz.
8. **Cache ve hafıza ayrılığı:** masaüstü ResultCache TTL/size/engine kimliğiyle
   yeniden kullanım sağlar; LLM Ghidra yolu cache/örtük fallback'i bilerek
   kapatır. Run içi `attempted`, cache ve uzun vadeli strateji hafızası ayrı
   sorunlardır. Cache sonucu yeni analiz/strateji başarısı diye gösterilmemeli.
9. **Router sınırlaması:** `select_model_route` politika fonksiyonudur; gerçek
   `HybridModelAdapter` yerel transport/çıktı hatasında buluta geçer. Geçerli ama
   yetersiz cevabı kalite/zorlukla yükseltmez; rol başına model seçmez.
   Hybrid context'i iki adapterin minimumuna bağlanır; daha geniş bir bulut
   penceresinden görev bazında yararlanma politikası yoktur.
   `CloudConsent.project`, yeni `decision_constraints`/motor coverage alanlarını
   taşımıyor; yeni routerda yetkili projection sözleşmesi ayrıca uyarlanmalı.
10. **Model yönetimi çakışması:** mevcut GUI load/unload yolu tek kullanıcı
    seçimine göre diğer modelleri boşaltır. Otomatik router'a bağlanmadan önce
    instance sahipliği ve aktif iş/VRAM lease'leri ayrılmalı.
11. **Kanıt semantiği:** payload hash bozulmayı yakalar, kötü niyetli DB sahibine
    karşı imza değildir. `monotonic_ns` makineler arası ortak duvar saati değil.
    Cross-run parent reddini kaldırmak yerine yetkili source-ref/import
    modeli; adresler için image base/RVA/trace zaman bağlamı gerekli.
12. **Eksik donanım/env doğrulaması:** VMware snapshot metadata fingerprint'i
    temiz disk içeriği kanıtı değildir. Genel VM clone/provision veya lab
    envanter servisi yok. Somut GuestChannel olmadan trace şeması yeterli olmaz.

## Yeniden kullanım kararı

Korunacak sahipler: mevcut Master/Context/EvidenceStore yürütme ve kanıt;
AgentTools güvenilir adapter; Ghidra pool native oturum; IDA provider DB kimliği;
Sandbox Manager disposable yaşam döngüsü; ArtifactStore içerik nesnesi;
Local/ChatGPT adapterleri transport; kurucu doğrulanmış Linux toolchain.

Yeni **Lab Manager**, bunların üstünde machine/capability/auth/operation
sınırı kurmalı. Sandbox Manager'ı genel admin amacıyla genişleterek NIC/snapshot
kurallarını delmemeli. Yeni model router adapterleri yeniden yazmadan karar,
ölçüm ve kaynak rezervasyonu katmanı eklemeli. Upstream analiz servislerinin
Python kopyası yerine mevcut CLI/MCP sözleşmelerine ince adapter tercih edilmeli.

Normal laboratuvarın interneti mevcut çalışma ihtiyacıdır. Gelecekte simüle ağ
ve kontrollü gerçek internet sandbox profilleri ayrı, sürümlü politikalar
olmalı; bugünkü NIC'siz v1 sessizce değiştirilmemeli. Windows 116 normal lab
olarak kalır; bilinmeyen hedef yürütme yetkisi kazanmaz.

## Kanıtların hızlı dizini

- [Faz 1](ORCHESTRATION-PHASE1.md): gerçek paralel worker ve kaynak/binary ayrımı.
- [Faz 2](ORCHESTRATION-PHASE2.md): bilinen ELF, üç motor, gerçek farklı strateji.
- [OAuth/Ollama/context](ORCHESTRATION-PHASE2-COMPLETION.md): gerçek cloud ve yerel sınır ölçümleri.
- [Faz 3A](SANDBOX-PHASE3A.md): gerçek VMware ret testi / simüle lifecycle ayrımı.
- [IDA MCP](IDA-MCP.md), [Critic xref](IDA-CRITIC-FOLLOWUP.md): gerçek Windows statik zinciri.

Son kanıt: run `9959398a0f5d41d1b8141a16bdab88a0`; IDA 220, Ghidra 222,
Critic 231 → Planning 237 → Analysis 239 → provider 243 / xref 244 → Critic 253;
karşılaştırmalar 225/247. Zincir doğrulandı; nihai `insufficient` ve
`goal_verified=false` korundu. Bu, otonom akışın kanıtıdır; nihai hedefteki
tam program anlama veya davranış eşdeğerliği başarısı değildir.
