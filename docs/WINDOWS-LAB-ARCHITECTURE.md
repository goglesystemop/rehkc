# Windows-native Worker ve genel Windows Lab Manager planı

**Güncelleme:** aşağıdaki `ab5ca70` planının W1 metadata dilimi uygulandı:
[kod/kullanım/gerçek Windows kanıtı](WINDOWS-LAB-W1.md). W2a platform sınırları da
[uygulandı ve doğrulandı](PLATFORM-W2A.md): gerçek Windows import smoke ve Linux
IDA/Ghidra recovery. [W2b-A](WINDOWS-LAB-W2BA.md) Windows foreground runtime
backend'i ve gerçek Worker recovery'sini ekledi. [W2b-B](WINDOWS-LAB-W2BB.md)
ayrı SCM Control/Executor, Service SID/ACL, Session 0 ve gerçek restart/crash
recovery ekledi; reboot ve interaktif logoff doğrulanmadı.
[W3-A](WINDOWS-LAB-W3A.md), ayrı SCM test profillerinde borrowed IDA read,
SSH relay, gerçek ajan kanıtı ve recovery ekler. [W3-B](WINDOWS-LAB-W3B.md)
aynı zincire ayrı profilde çevrimdışı TShark ekler. [W3-C](WINDOWS-LAB-W3C.md)
aynı Worker ile kaynak kodu bilinen sahipli Windows fixture’ında Frida trace,
detach ve recovery ekler. [W3-D](WINDOWS-LAB-W3D.md) aynı onaylı PE için
Ghidra ve Frida kanıtlarını ilişkilendirir, ardından sınırlı bir semantik
adayı bağımsız girdilerle sınar. Genel admin/GUI ve diğer Windows araçları
sonraki laboratuvar aşamalarındadır.
Aşağıdaki mevcut-mimari tablosu planın başlangıcındaki durumu anlatır;
taşınan POSIX mekanizmalarının güncel karşılığı W2a raporundadır.
Bu plan turuna ilişkin “bağlantı yapılmadı” ifadeleri tarihsel denetim kapsamıdır.

2026-11-02; incelenen HEAD `717fd3d`, dal `feat/local-orchestration-core`, başlangıç
ağacı temiz. **Plan; uygulama/deployment değildir.** Bu tur Windows'a bağlanılmadı,
servis/model/native test başlatılmadı; VM, ağ, snapshot, SSH/IDA MCP ve kurulu
REHKC 0.4.0 değiştirilmedi. Kamuya açık resmî belgeler okundu. `397 test / 26 suite`
önceki [doğrulama manifestinin](WORKER-CRASH-RECOVERY.json) sonucudur; bu tur yeniden
koşturulmuş test sayısı değildir.

Karar: **ince Lab Manager + yetenek/envanter registry'si; mevcut durable çekirdek
ve Worker/executor ayrımı korunur.** Önce SSH üzerinden sınırlandırılmış salt
okunur keşif; sonra Windows platform backend'i; en son ihtiyaç oldukça admin ve
GUI. İlk teslimat bütün araçları kuran yeni bir servis olmayacak.

İlgili belgeler: [araç matrisi](WINDOWS-LAB-TOOLS.md),
[ilk fazın doğrudan uygulanabilir işi](WINDOWS-LAB-PHASE1.md),
[kaynak/kanıt envanteri](WINDOWS-LAB-PLAN-EVIDENCE.json).

## 1. Doğrulanmış mevcut mimari ve yeniden kullanım

| Katman / kaynak | Bugün gerçekten var | Planlanan kullanım / eksik |
|---|---|---|
| A — `rea_orchestrator.py`, `rea_llm_orchestration.py`, `rea_model_adapter.py` | Yerel DAG scheduler, Planning/Analysis/Critic, yerel model ve izinli cloud yolları | Orchestrator korunur. Çok hostlu placement ve ölçüme dayalı model/kaynak router'ı henüz yok |
| Kalıcılık — `rea_task_store.py`, `rea_run_coordinator.py` | Run/task/attempt/bütçe/checkpoint/receipt, owner/fence ve resume | İşlem mantığı ve tablolar tekrar kullanılır. `/proc` owner kimliği Windows'a taşınmadan coordinator Windows-native değildir; ilk coordinator Kubuntu'da kalır |
| Sözleşme — `rea_operations.py` | Operation/Invocation/Authority, parameter schema, machine/effect/privilege/resource, discover/recover callback | Doğrudan mantıksal temel. Pre/postcondition ve rollback bugün çoğunlukla açıklama/callback; otomatik transactional admin executor varmış sayılmaz |
| B — registry/discovery | Worker tek profil için operations manifest ve OS/CPU envanteri verir | Çok makine catalog, freshness, fiziksel host kimliği, health/capacity/lisans görünümü eksik |
| C — genel Lab Manager | Ayrı genel Windows Manager yok | Registry + yerleştirme + hazırlık DAG'ı + sonuç toplamayı tek ince servis/modül olarak ekle; ikinci scheduler/receipt sistemi yazma |
| D/E — `rea_lab_worker.py`, `rea_lab_execution.py` | Control gateway + ayrı POSIX executor; authenticated reattach, lease, session ve resource admission | LabService/journal mantığı korunur; `ExecutionHost` Windows implementasyonu ve platform servisleri eksik |
| Journal — `rea_lab_store.py` | Tek writer SQLite FULL, durable operation/input/receipt, audit/nonce, `unknown` ve reservation | Şema ve state machine korunur. Host lock/ACL/durable artifact yazımı platform backend'inden sağlanmalı |
| Evidence/artefakt — `rea_orchestrator.py::EvidenceStore`, `rea_trace.py::ArtifactStore` | Scoped append-only evidence, SHA256 artefakt, import zinciri | SQLite mantığı taşınabilir; private-file açılışı ve artifact lock/fsync Windows-ready değil |
| RPC/import — `rea_lab_protocol.py`, `rea_lab_client.py` | HMAC+nonce+pinned Worker, Unix veya doğrulanmış HTTPS; atomik/idempotent import | Wire/receipt doğrulaması korunur. Windows secret store, named-pipe transport ve generic management results eklenmeli |
| F — `rea_agent_tools.py`, `rea_ida.py`, `rea_mcp.py`, `rea_analysis_session.py` | IDA dört read operation; Ghidra/RetDec/radare2 statik yolları; native lease/quarantine | IDA sonuç/template/instance doğrulaması korunur; local flock ve Ghidra process-tree taşıması gerekir. Diğer Windows araçları için yeni dar adapter'lar |
| Sandbox — `rea_sandbox.py`, `rea_sandbox_providers.py` | Proxmox REST, VMware vmrun, disposable allowlist, baseline/NIC/cleanup/karantina kapıları | Read-only inventory/inspect ortak envantere projekte edilebilir. Genel normal-lab yönetimi bu sınıfa sokulmaz. VirtualBox ve gerçek guest collector eksik |
| Paketleme — `rehkc_boot.py`, `rehkc_tools.py`, `packaging/` | Yönetilen Linux runtime/motor ve hash/health yaklaşımı | Manifest/health fikri tekrar kullanılır; Linux paketini Windows'a kopyalamak deployment değildir |

REA motoru, REHKC GUI'si ve bu dalın opt-in Python orkestrasyonu ayrı katmanlardır.
Upstream'de Frida/GDB/PCAP kaynaklarının bulunması bu scheduler'da Windows adapter
veya çalışan entegrasyon bulunduğunu göstermez. Windows SSH erişimi kullanıcı
envanterinden, IDA canlı başarıları önceki koşumlardandır; bu tur yeni bağlantı
doğrulaması yapılmadı. XRefer sürüm bildirimi ayrı adapter/health kanıtı değildir.

### Taşınabilirlikte saklı bağımlılıklar

- `rea_lab_execution.py`: `/proc`, boot ID, uid, flock, `/tmp`, AF_UNIX,
  POSIX signal ve `start_new_session`; Windows hosting için doğrudan kullanılamaz.
- `EvidenceStore` içinde `O_NOFOLLOW/getuid/0600`, `ArtifactStore` içinde flock ve
  POSIX ownership var. LabStore'u tek başına port etmek yeterli değildir.
- `rea_lab_protocol.py::private_secret`, Worker TLS key kontrolü ve profile init'i
  POSIX dosya güvenliğine dayanır; HTTPS branch'i tek başına Windows desteği sayılmaz.
- `rea_ida.py` module seviyesinde fcntl import eder. `rea_agent_tools` ve durable
  registry'nin eager import zinciri Windows import'unu da kırabilir; backend'ler
  lazily seçilmeli. CLI/GUI/diğer motorlar zorunlu bağımlılık yapılmamalı.
- `rea_mcp.py` ve `rea_analysis.py` native process group/child cleanup'ında Linux'a
  bağlı; lease mantığı korunup process ownership backend'i değiştirilir.
- EvidenceStore bugün `journal_mode=DELETE`, TaskStore/LabStore `synchronous=FULL`
  kullanır. WAL veya SMB paylaşımlı merkezi SQLite varmış gibi planlanmaz.
- `LabTools` yalnız `analysis.*` register eder, result import'unda yalnız
  `static_provider_observation` kabul eder. Genel `lab.*` işlemlerini buraya sadece
  adını ekleyerek açmak yetmez. W1 ayrı CLI/registry kullanır; generic receipt/event
  importer W2'de versioned allowlist ile genişletilir.
- LabService her run'ı katalogdaki bir target SHA'ya bağlar; host-only admin job
  bugün bu RPC'den çalıştırılamaz. İleride ayrı `input_scope` + management contract
  gerekir; binary hash kontrolü kaldırılmaz.

## 2. Katmanlar ve süreç sınırları

```mermaid
flowchart TD
    O["A: REA control plane / agents / TaskStore"] --> M["C: Lab Manager / hazırlık DAG / yerleştirme"]
    M <--> R["B: Lab Registry / snapshot / health / kapasite"]
    M --> S["W1: izinli SSH gözlemleri / sabit PowerShell"]
    M --> L["Mevcut Linux gateway + executor"]
    M --> W["D: Windows control service / authenticated RPC"]
    W --> E["E: bağımsız Windows executor service / tek journal writer"]
    E --> T["F: reviewed API / MCP / SDK / CLI adapter'ları"]
    E -. "gerekirse typed request" .-> P["Sonraki: ayrı privileged broker"]
    E -. "gerektiğinde session-scoped IPC" .-> G["Sonraki: kullanıcı oturumunda GUI Worker"]
    T --> A["SHA256 artifacts + native completion receipt"]
    A --> I["Mevcut idempotent import / EvidenceStore / Critic"]
    R --> H["Provider inventory: Proxmox REST / VMware / gelecekte VirtualBox"]
    M -. "ayrı policy domain" .-> B["Faz 3A Sandbox Manager / yalnız disposable profile"]
```

Registry ve Manager ilk etapta aynı Python uygulaması/SQLite bağlantısıyla
çalışabilir. Yeni dağıtık broker, microservice ağı veya ikinci LLM agent sistemi
gerekmez. Worker control ile executor ayrı süreç **ve Windows'ta ayrı SCM service**
olmalı; control restart/stop executor'ı durdurmamalı. İki servisin aynı wrapper
process/job'unda yaşaması bağımsızlık sağlamaz. GUI ve privileged broker daha
sonra ayrılır; bütün araçlar için zorunlu değildir.

### Platform sınırı — önerilen ince arayüzler

| Sözleşme | Paylaşılan mantık | POSIX / Windows somut backend |
|---|---|---|
| `ExecutionHost` | ensure/probe/forward/stop_owned semantiği | Mevcut PosixExecutionHost / SCM controller + named-pipe probe |
| `ProcessOwner` | operation/session/host/boot identity, bounded wait/result/cancel | `/proc`+process groups / process HANDLE+creation time+SID/session+Job Objects |
| `PrivateStorage` | SQLite şeması, canonical JSON, artifact-before-receipt sıralaması | flock/uid/fsync / LockFileEx+DACL+handle-based path check+durable replace |
| `SecretProvider` | anahtar kimliği, HMAC, rotation/version | owner-only secret / service-SID ACL; uygun hesapta DPAPI opsiyonel |
| `LocalExecutorChannel` | bounded framing, replay/fence, pinned executor | private Unix / explicit-DACL named pipe; remote istemci için verified HTTPS |
| `ServiceLifecycle` | ready/drain/stop/restart, bounded admission | foreground signals / SCM handlers/status/checkpoints |
| `ToolCapability` | parametreler, input/output, privilege/effect, recovery/validation | Her tool için reviewed API/CLI/SDK; somut eksik varsa GUI |

İlk platform refactor'ı yalnız bu seam'leri çıkarır; scheduler, agent döngüsü,
receipt/nonce semantiği yeniden yazılmaz. REA coordinator ilk Windows sürümünde
Kubuntu'da kalır; Windows'a taşımak ayrı hedef.

## 3. Windows hosting, izin ve kayıt kararları

**Service ve process ownership:** ilk hedef Windows 10 x64 VM 116; OS build,
hesap, Python ve dependency compatibility önce keşfedilir. Ayrı proje runtime'ı
kullanılır, IDAPython 3.13 özel ortamına/global Python'a paket kurulmaz. Python
tabanlı çekirdek korunur; Windows API wrapper'ı için proje-pinned pywin32 adaydır,
versiyonu gerçek runtime/build testiyle seçilir. C# ile ikinci orchestration
çekirdeği yazmak önerilmez.

SCM'de control ve executor için bağımsız lifecycle ve restart policy. Executor
yeni generation ile running→unknown uzlaştırmasını uygulamadan readiness vermez.
`SERVICE_STOP_PENDING` ve checkpoint/wait-hint ile uzun drain handler dışındaki
thread'de yapılır; SCM timeout'u completed demek değildir. Microsoft handler'ın
hızlı dönmesini ister. [SCM kaynak](https://learn.microsoft.com/en-us/windows/win32/services/service-control-handler-function).

Native child `CREATE_SUSPENDED` başlatılır, operation'ın executor-owned Job
Object'ine atanır, sonra resume edilir; stdout/stderr spool ve handle listesi
kontrollüdür. Job handle'ı gateway'e ait **olmaz**, child'a istemeden miras kalmaz.
İlk sürümde kendi child job'larında kill-on-last-handle-close executor kaybında
orphan'ları sınırlar; bu durumda final receipt yoksa sonuç unknown kalır.
Borrowed IDA GUI/shared MCP/sshd hiçbir job'a atanmaz veya öldürülmez. Nested job
uyumluluğu test edilir; atama başarısızsa sınırı sessiz breakaway ile aşılmaz.
Microsoft'un [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
belgesi kill-on-close ve nested/breakaway davranışını tanımlar. Bunlar sandbox
izolasyonu veya native completion ispatı değildir.

**GUI:** servisler Session 0'dadır. İlk service headless/API/MCP işleri içindir.
Gerekli bir tool fonksiyonu API/CLI/plugin ile elde edilemiyor veya yalnız belirli
interactive masaüstünde çalışıyorsa, kullanıcı SID+session ID'sine bağlı ayrı GUI
Worker devreye girer. Desktop kilitli/logoff ise görev paused/capability_unavailable
olur; otomatik oturum açma/UAC bastırma planlanmaz. GUI'den veri gelirken hedef
window/process ve input SHA kontrolü gerekir; ekran görüntüsü completion receipt
değildir. [Interactive Services](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services).

**Hesap/ACL:** ilk execution service düşük yetkili ayrı service identity; control
yalnız gerekli IPC erişimi alır. Executor journal/anahtarları sadece executor SID
ve açık yönetici bakım scope'una yazılabilir; binary/runtime dizini normal
istemciye yazılabilir olmaz. Licensed user tools için ayrı kullanıcı context'i
gerekebilir, LocalSystem varsayılmaz. [Service User Accounts](https://learn.microsoft.com/en-us/windows/win32/services/service-user-accounts).
Privileged broker daha sonra yalnız named operation+parametre+postcondition
alır; modelin shell/PowerShell/JS/Python'u veya serbest executable path'i yoktur.
OS admin/SYSTEM'e karşı attestation veya mutlak izolasyon iddia edilmez.

**IPC/secret:** uzak istemcide mevcut verified HTTPS + HMAC/nonce/client grants;
Windows internal IPC'de named pipe explicit DACL ve izinli SID/session kontrolü.
Varsayılan pipe ACL'ine güvenilmez: [Microsoft](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
varsayılan read erişimlerini açıklar. Health credential analysis yetkisi vermez;
gateway'in doğrudan executor SQLite'ını okuması yerine pinned deployment identity
ve authenticated probe kullanılır. DPAPI tek başına ACL yerine geçmez; user scope
service hesabına bağlı, machine scope başka yerel kullanıcıları dışlamaz.
[CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata).

**Kayıt/artefakt:** yerel NTFS üzerinde executor tek SQLite writer; DELETE/FULL
başlangıç ayarları korunur, SMB'ye ortak DB taşınmaz. LockFileEx/handle ownership,
reparse-point/hardlink/path canonicalization ve DACL test edilir. Artifact önce
aynı volume'da private temp'e yazılır, flush/hash/atomik yayınlama doğrulanır,
sonra SQLite receipt commit edilir; restart fetch sırasında tekrar hash kontrolü.
Eksik artefaktın karşılığı success değildir. Windows flush/durable rename
semantiği gerçek kesinti testleriyle kanıtlanmadan power-loss garantisi verilmez.
[LockFileEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex),
[FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers),
[SQLite atomic commit](https://sqlite.org/atomiccommit.html).
Event Log service/admission/error özetini taşır; asıl audit operation journal'dır.
Audit export Event Log'a düşemedi diye final sonucu tekrar çalıştırmaz; secret
ve tam örnek içerikleri Event Log'a yazılmaz.

## 4. Çok makine, kapasite ve Sandbox sınırı

Lab Registry: operator-enrolled logical `lab_id`, `machine_id`, provider ref
(node/VMID veya VMX), OS/arch/build, endpoints/auth references, tool descriptors,
privileges, health timestamp+TTL, CPU/RAM/GPU/VRAM/disk, isolation class, declared
license slots ve capacity reservations. IP/hostname konumdur, kimlik değildir;
SSH host key/TLS/Worker UUID ile pin edilir. Clone veya yeniden enrollment yeni
kimlik/generation gerektirir. Mevcut `LabStore.machine_id` profil UUID'sidir,
fiziksel host attestation'ı değildir.

Önce uyumluluk/policy/freshness/kapasite hard filter; sonra veri hareketi, araç
kalitesi, latency ve maliyet skorlanır. LLM talep/alternatif önerir; deterministic
admission yetki, bütçe ve reservation'ı son kez doğrular. Aynı fiziksel host'un
birkaç profile ayrılması RAM/GPU/lisansı çoğaltmaz. Çok REA istemcisi aynı
authoritative machine executor/resource broker'ına gider; SQLite'ı paylaşmaz.
İlk SSH-only sürüm mutating/native exclusivity iddiası vermez. Mevcut endpoint
IDA flock'u yalnız aynı state dizinini paylaşan yerel süreçleri kilitler; başka
REA makineleri ve harici IDA kullanıcıları için global kilit değildir.

Genel tool/resource key'i machine+tool-instance veya license pool'dur; mevcut
run-scoped kaynaklar korunur. Multi-worker shared capacity broker ileriki iştir.
Ghidra exclusive lease ve IDA per-query input/instance check son kapı olarak kalır.

Proxmox REST ve VMware inventory/inspect üzerinden adapter façade kullanılır;
mutating sandbox allowlist'i normal VM'ler için genişletilmez. VirtualBox yalnız
future provider slot'udur. Fiziksel makine hypervisor ref'i olmadan kaydolabilir.
Proxmox storage dar olduğu kullanıcı kısıtıdır; güncel boş GB ölçülmedi. Varsayılan
çözüm yeni büyük VM/clone/FLARE kurulumu değil, mevcut lab ve Linux araçlarının
yeniden kullanımıdır. Kurulum öncesi free space + bounded çalışma alanı + güvenlik
payı karşılanmıyorsa iş blocked olur. Kotalar/artefakt süresi açıkça planlanır,
eski evidence otomatik silinmez.

VM 116 normal internetli research/static lab'dır; interneti kapatılmaz ve
disposable malware sandbox olarak kaydedilmez. Bilinmeyen executable çalıştırmak
genel `process.start` yetkisinden türetilemez. Kaynağı bilinen benign fixture
ayrı scope'ta; şüpheli örnek yalnız Sandbox Manager'ın mevcut known-source,
snapshot, NIC'siz izolasyon, cleanup/karantina kapılarıyla ilerler. Kontrollü
internet/simüle ağ ileride ayrı sandbox policy sürümüdür; Faz 3A v1 değişmez.

## 5. Recovery sözleşmesi

| Kesinti | Güvenilir davranış / ilk Windows sürümünün kabulü |
|---|---|
| REA client veya SSH/RPC kopması | Mevcut operation/input ID korunur; native executor varsa status/fetch. SSH W1 gözlemi incomplete olarak kalır, bounded read-only yeni attempt mümkün; remote mutation replay yok |
| Windows control service ölümü/restart | Ayrı executor yaşıyorsa aynı operation'a reattach; valid receipt import edilir, dispatch tekrarlanmaz |
| Native child exit/crash | Exit code + trusted adapter postcondition + validated output ile failed/completed receipt; exit 0 veya PID'nin yokluğu tek başına yeterli değil |
| Executor ölümü | Running+receipt yoksa unknown, reservation/quarantine korunur. Tool-specific authenticated native receipt/status gerçekten varsa recover hook ayrıca yazılır; bugün IDA/Ghidra için yok |
| Windows reboot | Bitmiş receipt/artifact doğrulanarak korunur; in-flight unknown. PID/Job/process HANDLE reboot üzerinden devam etmez. Önceki boot identity/session geç yazamaz; installer reboot sonrası success postcondition olmadan varsayılmaz |
| Receipt/artifact/code/credential sapması | Fail closed/reconciliation_required; tekrar analizle boşluk kapatma veya guard otomatik silme yok |

`rea.native-recovery/1`, `rea.lab-receipt/1`, lease/fence ve import kimliği korunur.
Control restart executor generation'ı değildir. Schema genişlemesi additive ve
versioned olmalı; mevcut strict code/config pin'ini aşmak için eski checkpoint
sessiz migrate edilmez. Native adoption ve genel exactly-once garanti edilmez.

## 6. Fazlar, bağımlılıklar ve kabul kapıları

| Faz | Somut teslimat / önerilen dosyalar | Kabul ve regresyon |
|---|---|---|
| **W1 — read-only SSH Lab Manager** | `rea_lab_registry.py`, `rea_lab_manager.py`, `rea_lab_ssh.py`, `rea_lab_manage.py`, fixed PowerShell inventory; [detaylı görev](WINDOWS-LAB-PHASE1.md) | Kubuntu contract+malformed/injection/disconnect/resume; mevcut 397 test. Opt-in Windows envanteri gerçekse ayrı rapor. Makineye servis/tool/config yazılmaz |
| **W2a — platform seam'leri** | `rea_lab_platform.py` / POSIX backend; EvidenceStore/ArtifactStore/secret/Ida lease'e dar injection, lazy platform imports | POSIX 397+W1 geçer, aynı mevcut live recovery davranışı; Linux'ta Windows API fixture sonuçları yalnız simülasyon. Worker core Windows'ta import edilebilmeli |
| **W2b — Windows-native execution** | `rea_lab_windows.py`, `rea_lab_windows_service.py`, ACL storage+pipe+process/job backend, proje runtime manifest'i | Önce Windows benign source-known child: control kill, duplicate op, executor kill→unknown, stale write/bozuk artifact/ACL/cancel. Sonra service stop/restart, opt-in gerçek reboot. Bu fazın deployment'ı ayrı onaylı görevdir |
| **W3 — dar gerçek araç E2E** | Existing IDA read adapter'ını native backend'e bağla; varsa TShark offline pcap reader; generic management receipt/event allowlist | İlk IDA borrowed DB: hash/instance+function/pseudocode, control cut→same-run import→Critic. TShark bilinen pcap parse; araç yoksa install değil unavailable. Başarı local/native/model seviyelerine ayrı ayrılır |
| **W4 — yetkili hazırlama/admin** | [W4-A](WINDOWS-LAB-W4A.md) özel veri paketi ve rollback. [W4-B](WINDOWS-LAB-W4B.md) ayrı broker ve tek test servisinin SCM yaşam döngüsü. [W4-C](WINDOWS-LAB-W4C.md) demand-start provisioning, nesne DACL devri ve kanıtlı sağlık. [W4-D](WINDOWS-LAB-W4D.md) kapsamlı SSH aktivasyonu ve portable PE preflight. | Katalog, authority, postcondition, recovery ve rollback. Makine kapsamlı MSI, registry, driver ve reboot ayrı yetki ve doğrulama gerektirir. |
| **W5 — debugging/collector + gerektiğinde GUI** | [W5-A](WINDOWS-LAB-W5A.md) x64dbg headless, Frida/Ghidra korelasyonu ve debugger recovery. Procmon ve daha geniş collector kapsamı sonraki işler. `rea_lab_gui.py` sadece kanıtlanmış ihtiyaçta; Faz 3B collector ayrı hat | Benign Windows programında bağımsız beklenen trace; no user process attach. API/CLI/plugin eksiği gösterilmeden GUI eklenmez. Unknown sample normal lab'da çalışmaz; sandbox policy testleri korunur |

W2 native kalıcılık **uzun remote işler, client/SSH/logoff'tan bağımsız sürdürme,
authoritative machine lease ve yönetim yan etkilerini journal'lama gerektiğinde**
zorunludur. W1 short bounded discovery için önce kurulması gerekmez. W1/W2a ve
policy/schema testleri Kubuntu'da yapılabilir; gerçek HANDLE/ACL/SCM/pipe/reboot
kanıtı yalnız Windows'ta alınır. W3'ün ilk uçtan uca görevinde Planner lab
capability seçer, Analysis mevcut IDA read operation'ını native executor'a
gönderir, control kesilir, aynı RUN_ID receipt'i alır, Critic evidence'ı tekrar
değerlendirir. Analiz `insufficient` kalırsa değiştirilmez.

## 7. Mevcut belgelerle tarih farkları

- `ARCHITECTURE-CURRENT.md` altındaki c19792e envanteri tarihsel; P1 yokluğu,
  RAM-only task ve native control kesinti sınırları bugünün eksikleri değildir.
- `ROADMAP.md` ilk üç öncelik tablosu başlangıç gerekçeleridir; P1 ve P2a'nın
  ilk dilimleri şimdi mevcut. Bu plan P2a/Windows sırasını ayrıntılandırır;
  model router ve semantik/Faz 3B tamamlandı anlamına gelmez.
- `LAB-WORKER.md` Worker-owned sözü mantıksal execution servisi içindir;
  `717fd3d` itibarıyla control ile executor ayrıdır. `WORKER-CRASH-RECOVERY.md`
  gerçek doğrulama sınırını belirler.
- Sandbox Faz 3A'nın Proxmox erişim envanteri tarihsel ve API koşulludur;
  Proxmox SSH erişimi ile Windows guest SSH aynı erişim değildir. Genel lab
  envanteri bu farkı kapatmadan guest yönetimini mevcut saymaz.

Sonraki doğrudan iş: **W1, yalnız salt okunur Windows Lab Registry + SSH inventory
ve durable uygunluk raporu.** Native servis kurulumuna bu plan turunda başlanmaz.
