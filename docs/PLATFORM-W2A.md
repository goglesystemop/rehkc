# W2a — Platform sözleşmeleri ve Windows hazırlığı

**Sonraki uygulama:** [W2b-A gerçek Windows backend/Worker](WINDOWS-LAB-W2BA.md)
tamamlandı. Aşağıdaki unimplemented/capability ifadeleri `7ff8fe6` W2a kapsamını
anlatır; güncel Windows foreground desteği ve kapalı kalan özellikler yeni rapordadır.

2026-11-02; başlangıç `dadcb3f`, dal `feat/local-orchestration-core`, temiz ağaç.
Önce **439 baseline testi** yeniden geçti. Son durumda **462 test / 31 suite**
başarılıdır: 439 eski + 23 yeni. [Kaynak/canlı kanıt manifesti](PLATFORM-W2A-EVIDENCE.json).
Windows-native Worker **uygulanmadı**; mevcut Linux yürütme yolu korunarak OS
mekanizmaları backend'lere taşındı. Yeni scheduler, DB veya agent çekirdeği yok.

## Sözleşmeler ve seçim

[rea_lab_platform.py](../app/rea_lab_platform.py) import-safe sözleşmeler:

| Arayüz | Sorumluluk / somut Linux backend |
|---|---|
| `ExecutionHost` | ensure/forward/stop_owned; mevcut `PosixExecutionHost` ayrıca authenticated probe uygular. Bir daha journal/scheduler yazmaz |
| `ProcessOwner` | Process birth/coordinator identity, liveness tri-state, spawn, child ownership, signal group/identity, exited ve memory discovery |
| `PrivateStorage` | Private directory/file, symlink/hardlink/mode/owner kontrolü, acquire/release/context lock, file/directory flush, no-overwrite object publish, atomic replace |
| `SecretProvider` | Bounded private dosya okuma ve mevcut 32-byte HMAC key formatı; OAuth/SSH credentials yeniden yorumlanmaz |
| `LocalExecutorChannel` | Private endpoint üretimi, bounded request/reply ve listener; wire/HMAC/nonce doğrulaması eski protocol katmanında kalır |
| `ServiceLifecycle` | Stop-handler kapsamı ve ready/draining/stopped bildirimi; POSIX signal handler'ları kapsam çıkışında geri yüklenir. Bu bir Windows SCM implementasyonu değildir |

[rea_lab_platform_posix.py](../app/rea_lab_platform_posix.py) mevcut Linux
mekanizmalarının somut sahibidir: `/proc`/boot/start ticks, uid, private modes,
O_NOFOLLOW, flock, process groups/signals, `/tmp`/Unix sockets, fsync/link/replace.
fcntl yalnız lock operasyonunda import edilir; modül import'u OS probe yapmaz.

[rea_lab_platform_windows.py](../app/rea_lab_platform_windows.py) açıkça
**unimplemented** production backend'dir. Capabilities private_storage/process_owner/
native_process/mcp_stdio/local_ipc/service_lifecycle/secrets için False'tur;
işlem çağrısı `PlatformUnavailable` verir. uid kontrolünü atlamak, chmod'u ACL
saymak, os.kill ile Windows process ownership taklit etmek veya sessiz POSIX
fallback yoktur. Selection OS'ye göre lazy yapılır; environment/RPC/model alanı
ile backend/handler seçilmez. Trusted `using_backend` ve constructor injection
yalnız embedding/test içindir.

## Değişen modüller

| Kaynak | Yapılan dar değişiklik |
|---|---|
| `rea_orchestrator.py::EvidenceStore` | Private file açılışı storage backend'inden; unsupported storage parent/SQLite yaratılmadan reddedilir. Aynı connection/schema/append-only mantık |
| `rea_task_store.py` | `process_identity`/`owner_alive` ince backend delegasyonları. Linux owner document formatı, fence/lease ve SQLite işlemleri aynı |
| `rea_lab_store.py` | Tek writer lock, root/artefakt/DB güvenliği ve directory flush backend üzerinden. Receipt/state machine değişmedi |
| `rea_trace.py::ArtifactStore` | Quota/publication lock, file flush, no-overwrite hardlink publish ve verify backend üzerinden; aynı SHA256 adresleme ve bounded store |
| `rea_lab_protocol.py` | SecretProvider + LocalExecutorChannel; HMAC, nonce, freshness, response pin, limits ve HTTPS doğrulaması değişmedi |
| `rea_lab_execution.py` | Host ensure/stop/forward süreç/IPC/storage/lifecycle interface'lerini kullanır. Control/executor ayrımı ve authenticated reattach aynı |
| `rea_lab_worker.py` | Unix listener ve TLS key/profile güvenliği backend üzerinden; native backend girişinde runtime capability kontrolü |
| `rea_ida.py` | Module-level fcntl kaldırıldı; private root, timed exclusive lease, pending marker flush backend'de. DB/hash/instance/template ve quarantine kuralları aynı |
| `rea_mcp.py`, `rea_analysis.py` | Descendant birth identity, group cleanup, spawn ve Linux memory discovery backend'e; stdio MCP constructor runtime `mcp_stdio` capability ister |
| `rea_agent_tools.py` | Ghidra `AnalysisSessionPool` ve `SelectedTargetTools` lazy-load; AgentTools yaratma/close Ghidra başlatmaz veya unused pool oluşturmaz |
| `rea_sandbox.py`, `rea_sandbox_providers.py` | Lease/dirty marker/flush, VMware child kontrolü ve private Proxmox token dosyası backend'e; izin/izolasyon/baseline/restore/karantina policy'si değişmedi |
| `rea_lab_registry.py`, `rea_lab_ssh.py` | W1 private file/immutable request ve local SSH child cleanup backend üzerinden. Fixed PowerShell/SSH pin ve metadata/TTL mantığı aynı |
| `packaging/ci_release.py` | Yeni iki test suite'i CI listesine eklendi; release/version/installer çalıştırılmadı |

Runtime capability, araç kurulu/çalışır testinin yerine geçmez. Linux backend
bir mekanizma sağlar; toolchain/target/config/lease adapter kapılarından ayrıca
geçilir. `AgentTools` veya IDA import edilebiliyor diye Windows native analiz
advertise edilmez.

## Korunan davranış ve güvenlik

- EvidenceStore, TaskStore ve LabStore aynı DB/receipt/evidence mantığını kullanır.
  DELETE journal + FULL durability ayarları korunur; ikinci broker/SMB DB eklenmedi.
- Başarılı native receipt, fsync edilmiş SHA256 artefaktından sonra commit edilir.
  Publish/flush hatası false completion üretmez. Idempotent import map/transaction
  ve mevcut static provider provenance yolları yeniden yazılmadı.
- Linux process identity alanları ve owner liveness tri-state korunur. Foreign/
  unverifiable owner dead varsayılmaz. Signal identity önce birth+owner doğrular;
  process varlığı/exit'i hiçbir yerde native success receipt sayılmaz.
- Control ölümü executor session'ı değildir. Executor ölürse receipt'siz running
  işi unknown ve reservation korunmuş kalır. Stale write/fence, nonce replay,
  duplicate operation ve authority testleri geçer. Exactly-once iddiası yoktur.
- Platform refactor, Faz 3A'nın known-source/disposable/snapshot/no-NIC/cleanup/
  quarantine kapılarını değiştirmedi. Normal VM116 lab'ının ağına müdahale edilmedi.
- Kaynak `code_identity` değiştiği için eski kodla açılmış checkpoint'i sessiz
  migrate etme yoktur; mevcut strict config/code pin kuralı geçerlidir. Önceki
  kanıtlar/test profilleri korunur; canlı deney yeni private profilde yapılmıştır.

## Testler ve gerçek doğrulama

### Linux ve fixture testleri

[test_lab_platform.py](../tests/test_lab_platform.py) 21 test:
storage/secret permissions, symlink/hardlink/mode reddi, exclusive lock/release,
flush-before-publish, failed publication/no temp leak, LabStore final receipt /
late completion reddi, aynı SQLite schema/connection, gerçek owned child'a
yanlış birth ile signal reddi, lifecycle handler restore, gerçek private IPC.
Executor'ın receipt drain'i boyunca stop handler'ın kurulu kalması ayrıca test
edildi; tekrarlanan TERM cleanup sırasında varsayılan signal davranışına dönmez.

`RecordingStorage` **Linux'a delegate eden test double**'dır; Windows durability/
ACL kanıtı değildir. `WindowsIdentityDouble` SID/FILETIME/generation biçiminde
**simüle veri** üretir. Aynı coordinator receipt/resume ve unverifiable-owner
lease refusal, gerçek Linux SQLite ile bu veri biçiminde doğrulandı; HANDLE/SCM
API'si çalıştırılmadı. Native Worker restart/SIGKILL, atomic import ve W1 resume/
TTL testleri mevcut baseline suite'lerinde de yeniden geçti.

[test_platform_imports.py](../tests/test_platform_imports.py) 2 test: fcntl/resource
ve eager process/socket/proc probe guard'ıyla çekirdek import'u; target core
dosyalarında doğrudan POSIX primitive sızıntısının regresyon kontrolü. Bu Linux
guard testi tek başına Windows'ta çalıştırılmış test sayılmaz.

### Gerçek Windows Python import smoke — başarılı

[windows_platform_import_live.py](../tests/windows_platform_import_live.py) ve
[sabit loader](../tests/windows_platform_import_loader.py), mevcut enrolled SSH
endpoint/key referanslarıyla mevcut **Windows Python 3.11.9 x64** üzerinde
**23 çekirdek modülü** import etti. Kaynaklar SHA256 doğrulanarak stdin'den
**belleğe** yüklendi; `-I -S -B` kullanıldı. Uzak source dosyası/agent/package/
service kurulmadı veya kullanıcı Python/IDAPython ortamı değiştirilmedi.

Sonuç: `sys.platform=win32`; POSIX backend yüklenmedi, Ghidra pool eager-load
edilmedi, Windows capabilities False ve unsupported storage açıkça reddedildi.
Bu gerçek import uyumluluğu kanıtıdır; filesystem-based Windows paketleme,
ACL/lock/flush/Job/SCM/named-pipe veya native execution testi değildir.

İlk PowerShell→Python relay iki kez timeout oldu; blocked kayıtları korundu.
Doğrudan SSH Python bootstrap'ına geçildi. İlk direct denemede smoke guard'ı,
CPython `subprocess`'in opsiyonel `import fcntl`/ImportError fallback'ini gereksiz
AssertionError ile bozuyordu; guard gerçek Windows yokluğunu ModuleNotFoundError
ile koruyacak şekilde düzeltildi. Son deneme geçti. Önceki başarısızlıklar yeni
başarıyla overwrite edilmedi. Metadata karşılaştırmasında mevcut iki Python
sürecinin PID/birth/image kimlikleri korundu, ek import helper kalmadı.

### Gerçek IDA/Ghidra POSIX recovery — başarılı

[platform_native_recovery_live.py](../tests/platform_native_recovery_live.py)
yeni, izole profilde mevcut IDA MCP tüneli ve Ghidra'yı kullandı. Hedef bilinen
Notepad SHA `baefafd4c558e8ec66a5772b8ac8dc18d51789ccaf97be5fc66cd63a71caf75c`,
adres `0x14000ad5c`; executable **yürütülmedi**.

Run `469b3fea3501498a99c459af4b99807b`: gerçek Ghidra AnalyzeHeadless child'ı
sürerken yalnız kendi gateway'i SIGKILL edildi. Yeni gateway aynı executor'a
reattach etti; final IDA/Ghidra packet'leri input/worker/machine/manifest/result
SHA ile doğrulandı. Aynı operation tekrar submit/fetch edilince packet değişmedi;
iki native operation için dispatch sayısı **birer** kaldı. Sonunda yalnız test
gateway/executor'ı normal drain/cleanup ile kapatıldı. Ortak IDA MCP/SSH/VM'ler
ve kullanıcı Ghidra oturumları öldürülmedi.

Bu kısa **native-only** testtir: yeni LLM/Planning/Analysis/Critic koşumu veya
native sonuçları TaskStore'a canlı yeniden import testi gibi sunulmaz. O yolların
mevcut regresyonları geçti. IDA/Ghidra eşdeğerlik doğrulaması iddiası yoktur.

Ham log/SQLite/packet/import çıktıları repo dışında
`../orchestration-platform-w2a/` altında; source/artifact hash'leri JSON manifestte.
Gerçek endpoint/credential referansları source veya örneklere gömülmedi.

## W2b için somut kalan işler

1. Windows `PrivateStorage`/`SecretProvider`: DACL/service SID, reparse/hardlink
   handle kontrolleri, LockFileEx, bounded secret erişimi, artifact flush/atomic
   yayınlama ve SQLite restart testleri. chmod/uid no-op fallback yapılmamalı.
2. `ProcessOwner`: HANDLE + creation time + boot/generation, owned Job Objects,
   child/session budget ve verified wait/stop. Borrowed IDA/shared servisler kendi
   child job'una alınmamalı. Windows owner liveness API'si gerçekten uygulanmalı.
3. `LocalExecutorChannel`: explicit-DACL named pipes/peer SID ve pinned executor
   identity; remote verified HTTPS key/config erişimi. Mevcut HMAC/nonce/fence
   sözleşmesi korunmalı.
4. `ServiceLifecycle`/Windows `ExecutionHost`: ayrı control ve executor SCM
   lifecycle/readiness/drain/restart, proje-local runtime/pywin32 sürüm pin'i ve
   service-account seçimi. Session 0 headless; GUI sonraki somut ihtiyaçtır.
5. Linux stdio MCP'nin pipe/selectors ve `rea_native_guard.py` resource-limit
   implementation'ları Windows native adapter'ı değildir. `mcp_stdio=False` ve
   unimplemented process backend'i şu an bunları engeller; Windows pipe I/O ve
   job-based native budget guard port edilmeden capability açılmamalı.
6. Önce Windows source-known benign child üzerinde control kill, duplicate op,
   executor death→unknown, ACL/receipt corruption, restart/reboot testleri; sonra
   mevcut IDA borrowed DB read operasyonu. Native adoption veya bağımsız server
   operation receipt yoksa unknown kalır. W3 tool smoke/admin/GUI hâlâ ayrı.

Windows-native Worker'ın yazılmasına engel olan çekirdek POSIX mekanizmaları
artık tek backend sınırındadır. Import smoke geçmiştir; **W2b OS backend'lerini
gerçekleştirmek hâlâ gereklidir**. Bu tur GitHub push/release, 0.4.0 kurulumu,
VM/snapshot/ağ değişikliği, Windows servis/agent kurulumu veya mevcut servisleri
durdurma yapılmadı.
