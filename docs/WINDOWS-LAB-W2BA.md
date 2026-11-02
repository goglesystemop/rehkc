# W2b-A — Gerçek Windows-native backend ve Worker

**Sonraki dilim:** [W2b-B](WINDOWS-LAB-W2BB.md) ayrı Windows SCM servislerini
ve yeni service-private profilleri ekler. Aşağıdaki “SCM uygulanmadı” ifadeleri
W2b-A'nın tarihsel teslimatını tanımlar; bu profillerin ACL'leri değiştirilmedi.

2026-11-02. Başlangıç `7ff8fe6`, dal `feat/local-orchestration-core`, temiz ağaç.
Önce **462 baseline testi** geçti. Sonuç: Linux'ta **469 test / 32 suite**,
Windows VM116'da **17 gerçek native test**, ayrıca ayrı ikinci SSH oturumu testi.
[Kaynak/kanıt manifesti](WINDOWS-LAB-W2BA-EVIDENCE.json).

Windows foreground/test-owned background Worker artık gerçek NTFS, Win32 Job,
private named pipe ve mevcut SQLite journal/receipt katmanını kullanıyor.
Kalıcı Windows servisi **kurulmadı**, SCM uygulanmadı. IDA/Ghidra Windows portu
ve stdio MCP desteği bu sonuçla tamamlanmış sayılmaz.

## Uygulama sınırları

| Modül | Somut sorumluluk |
|---|---|
| `rea_win32.py` | Pointer-size doğru ctypes Win32 imzaları, security descriptor/ACL/SID, overlapped bounded I/O. Yalnız Windows backend lazy seçildiğinde yüklenir |
| `rea_lab_windows_storage.py` | Local NTFS, CreateFileW handle/owner/DACL, ancestor reparse reddi ve rename paylaşımını kapatma, hardlink reddi, LockFileEx, güvenli temp, FlushFileBuffers ve same-volume publication |
| `rea_lab_windows_process.py` | HANDLE + FILETIME + kernel boot GUID + SID/session/image identity, suspended create → Job assign → resume, handle inheritance allowlist, owned Job ve bounded stdout/stderr/wall/memory/CPU policy, foreground stop event |
| `rea_lab_windows_ipc.py` | Local-only named pipe, FIRST_PIPE_INSTANCE, explicit DACL, impersonated peer SID, identification-only SQOS, bounded overlapped framing/ACK, en fazla 8 aktif bağlantı |
| `rea_lab_platform_windows.py` | Gerçek Windows backend seçimi; Linux/diğer hostta unavailable sınırı korunur. Windows API'si Linux'ta emüle edilmez |
| `rea_lab_execution.py` | `WindowsExecutionHost`, aynı authenticated probe/config/code pin/reattach ve gateway/executor akışı; yeni scheduler yok |
| `rea_lab_windows_backend.py`, `rea_lab_windows_hash.py` | Normal ürün CLI'si için dar `lab.file.sha256` işlemi: yalnız onaylı hedefi DATA olarak okuyan sabit source-known native child; shell/target execution/model Python yok |
| `rea_lab_worker.py`, `rea_lab_protocol.py` | Mevcut HMAC/nonce/fence/Authority protokolüne `pipe:` transportu; Windows normal backend/CLI seçimi. POSIX `--engine` şartı korunur |
| `rea_trace.py`, POSIX storage | Ortak secure temporary-file sınırı; POSIX davranışı korunur |
| `rea_lab_store.py` | Stale completion artık artefakt yayımlamadan önce de reddedilir; final transaction kontrolü ayrıca korunur |
| `rea_analysis.py` | Linux resource guard Windows'ta yanlışlıkla çalışmaz; runtime capability kapısı |

EvidenceStore/TaskStore/LabStore şemaları, tek SQLite connection, scheduler,
Operation/Authority, run lease/fence, worker session, SHA256 receipts ve atomik /
idempotent import yeniden yazılmadı. [W1](WINDOWS-LAB-W1.md) metadata ve TTL/resume
anlamı, Faz 3A sandbox snapshot/no-NIC/cleanup/quarantine korumaları korunur.

## Güvenlik ve doğrulama kapsamı

Private NTFS nesneleri için current user SID ve SYSTEM dışında allow ACE kabul
edilmez. Protected DACL oluşturulur; mevcut yabancı/güvensiz ACL otomatik
onarılmaz. UNC/device/ADS/reserved-name/traversal, ancestor reparse, final reparse
ve çoklu hardlink reddedilir. File truncation, mevcut handle güvenliği
doğrulandıktan sonra yapılır. Windows `chmod`/uid/flock taklidi yoktur.

Child birincil thread'i askıdayken kendi Job'una alınır; assignment başarısızsa
child çalıştırılmadan sonlandırılır. Mevcut GUI/IDA/MCP/SSH kullanıcı süreçleri
Job'a alınmaz. Native child Job'u kill-on-close ve kaynak sınırları taşır.
Gateway/executor Job yaşamı ayrıdır; control'ün sonlanması executor'ı öldürmez.
Sinyal yerine private stop event kullanılır; zorla termination test harness'inin
doğrulanmış kendi birth identity'leriyle sınırlı çağrılarında kullanıldı.
Model/remote RPC'ye genel PID/shell/Python çalıştırma arayüzü eklenmedi.

Process identity PID tek başına değildir: creation FILETIME, boot GUID,
token SID, session ve image-path hash bağlanır. Tamamlanma ayrıca durable operation
receipt ister. Boot GUID, Windows 10 x64 üzerinde doğrulanan
`NtQuerySystemInformation(SystemBootEnvironmentInformation=90)` ile okunur;
bu native ABI gelecekteki tüm Windows sürümleri için garanti edilmez.
Desteklenmezse fail-closed olur; uptime/tarih tahminine düşülmez.

Named pipe ağdan istemci kabul etmez. DACL, gerçek impersonated token SID ve
HMAC birlikte kullanılır; peer PID tek başına kimlik doğrulama değildir.
Ürün Lab nonce/freshness/worker ID/lease/fence doğrulaması değişmedi. Bounded ACK,
sunucu disconnect'i öncesinde istemcinin yanıtı tüketmesini sağlar; kötü istemci
nedeniyle sınırsız `FlushFileBuffers(pipe)` beklemesi yoktur.

### Durability sınırı

File `FlushFileBuffers`, SHA256 doğrulaması, SQLite DELETE journal + FULL ve
same-volume `MoveFileExW(WRITE_THROUGH)` kullanılır. Gerçek process crash ve
orderly restart sonrası receipt/artefakt okuması doğrulandı.

**Directory fsync, volume flush, disk controller/power-loss/reboot garantisi
kanıtlanmadı.** Win32 directory fsync yerine sessiz no-op başarı verilmez:
`flush_directory` private directory'yi doğrular ve açık limitation profili döner;
bu profil executor identity ve receipt'in `storage_durability` alanında taşınır.
WRITE_THROUGH çağrısı, özellikle aynı volume rename için bağımsız bir güç
kesintisi kanıtı sayılmaz. Sistem-wide volume flush/yetki değişikliği yapılmadı.

## Gerçek testler

Testler mevcut Windows **Python 3.11.9 x64**, Windows 10 build **19045** üzerinde,
enrolled/pinned SSH ile yürütüldü. Kaynaklar SHA256 doğrulanarak yeni, DACL ile
korunan proje dizinine yazıldı. Kurulu Python/IDAPython paketleri değiştirilmedi.
Bu, W2a in-memory import'undan farklı olarak gerçek dosya tabanlı çalışma testidir.

[`windows_backend_live.py`](../tests/windows_backend_live.py) 17 gerçek test:

| Kapsam | Doğrulanan sonuç |
|---|---|
| Backend/import | Windows native backend; POSIX backend yüklenmedi; kapalı capabilities doğru |
| ACL/secret | Owner/SID ve DACL gerçek API'den; Everyone grant reddi, unsafe secret reddi |
| Yollar | Türkçe/boşluklu NTFS yol, gerçek junction ve hardlink reddi, ADS/UNC/traversal reddi |
| Lock | Gerçek LockFileEx; aynı ve farklı süreçten contention ve release |
| Storage | SHA256 artefakt/secret, file flush ve bozulma reddi |
| Process | Gerçek child, UTF-8 çıktı, HANDLE/creation identity, stale birth reddi, verified exit |
| Boot/owner | Kernel GUID, current owner live, foreign host unknown, eski boot dead |
| Kaynak | Bounded stdout/stderr, wall timeout, Job 32 MiB limitinde 64 MiB allocation reddi; host OOM oluşturulmadı |
| IPC | Gerçek named pipe; anonim token erişimi ve oversized frame reddi; valid istemci devam eder |
| Durable core | Gerçek Windows owner ile TaskStore/RunCoordinator completed resume; handler bir kez |
| Ürün CLI | Normal `init → serve → executor → lab.file.sha256 → receipt/fetch`; native target execution yok |
| Control crash | Kendi control'ü zorla kesildi; aynı executor ve native child devam etti; duplicate dispatch yok |
| Executor crash | Kendi executor'ı kesildi; owned child Job ile temizlendi; running → unknown, reservation ve tekrar etmeme korundu |
| Generation | Gerçek executor restart'ından sonra stale generation verisiyle journal completion çağrısı, artefakt veya receipt yazamadan reddedildi; dış tool'dan geç callback testi değildir |
| Restart/auth | Receipt/artefakt restart'ta korundu; yanlış client ve restart sonrası persistent nonce replay reddedildi |

Uzun süreli native fixture, yalnız repo'daki sabit
[`windows_benign_child.py`](../tests/windows_benign_child.py) kodudur.
Test-only bekleme/crash registry'si [`windows_worker_fixture.py`](../tests/windows_worker_fixture.py)
ile **trusted startup code** olarak verilir; config/RPC/modelden module/command
seçilmez. Normal ürün registry'sinde bu test işlemleri yoktur.

`windows_worker_live.py` sabit bootstrap'ı ve kaynak manifestini mevcut SSH'ye
gönderir; başarısız/ara denemeler ayrı dizinlerde tutulur. İlk denemede pipe
disconnect unread-response yarışı ve exit edilmiş process'e image sorgulama
hatası bulundu/düzeltildi. İlk denemeye ait üç idle test executor'ı, sıfır işlem
journal'ı + source pin + birth identity doğrulanarak normal kapatıldı.
Başarısız deneme gerçek başarı olarak sayılmadı; logları korundu.

### SSH kapanışı ayrı gerçek deneydir

İlk SSH'de oluşturulan control/executor/native child bırakıldı; SSH gerçekten
kapandı. İkinci SSH bağlantısı aynı control ve executor'ı kernel identity +
authenticated IPC ile buldu, child'ı tamamlatıp tek dispatch receipt'ini aldı.
Sonunda bu üç test sürecinin temizlendiği doğrulandı. Breakaway bu makinede
başarılıydı. Bu **bir gerçek foreground/session deneyi**, SCM autostart veya
user logoff/reboot/uzun soak garantisi değildir.

Son envanterde W2a kaydındaki mevcut iki Python/IDA MCP sürecinin PID/birth/image
kimlikleri aynıdır; test helper/executor kalmamıştır. Diğer kullanıcı süreçleri
sonlandırılmadı; Windows servisi/VM/ağ/snapshot yapılandırması değiştirilmedi.

### Son koşum kimlikleri

| Gerçek senaryo | RUN_ID | Sonuç |
|---|---|---|
| Windows normal ürün CLI | `f54aebf48b2a4e0c8841f7cb9ab8fc30` | Hash/observation/receipt tamamlandı |
| Windows control crash | `5faca2f7b94e41619016d9326d4ac38b` | Aynı executor; dispatch 1 |
| Windows executor crash | `8ec7072b53f747f5971aa0c6e0b55126` | `unknown`; dispatch 1; reservation tutuldu |
| Windows ikinci SSH | `edced599f677415db64f512fa2df997d` | Aynı control/executor/child; dispatch 1 |
| POSIX IDA/Ghidra | `a9b63b1e229d4312b0c52fb9d332aa4b` | İki motor için birer dispatch |

Tam OPERATION_ID, worker/session/machine, receipt/artifact SHA256 ve scoped
observation referansları [manifesttedir](WINDOWS-LAB-W2BA-EVIDENCE.json).
Windows receipt observation ID'leri Worker içi scope'tur; farklı run'lar için
global EvidenceStore ID'si gibi yorumlanmamalıdır.

### POSIX ve fixture regresyonları

462 eski + [`test_windows_platform.py`](../tests/test_windows_platform.py) içindeki
7 yeni Linux contract/regression testi = **469**. Windows-name double ve kaynak
guard testleri **Windows API testi değildir**. CI bu Linux suite'ini içerir;
17 gerçek Windows testi ayrı opt-in harness'tir.

Gerçek POSIX IDA/Ghidra deneyinde yalnız yeni test gateway'i SIGKILL edildi;
aynı executor IDA/Ghidra sonuçlarını tamamladı, birer native dispatch ve valid
receipt doğrulandı. Bilinen Notepad örneği yalnız statik okundu, yürütülmedi.
Bu native-only regresyon yeni LLM/Planning/Critic canlı koşumu sayılmaz.

Ham JSON/log/SQLite/SHA256 nesneler repo dışında `../orchestration-windows-w2ba/`
altındadır; manifest güncel runtime source identity ve artefakt hash'lerini bağlar.
Gerçek endpoint, kullanıcı, credential/key path veya anahtar içeriği repoya eklenmedi.

## Kullanım ve açık capabilities

Windows'ta mevcut, operatörce onaylı Python ve kaynak checkout üzerinden:

```powershell
& $reaPython -S -B "$reaSource\app\rea_lab_worker.py" init --root $reaState --target $approvedInput
& $reaPython -S -B "$reaSource\app\rea_lab_worker.py" serve --config "$reaState\server.json"
# Aynı izinli Windows session'ından, executor'ı receipt drain ile kapatmak için:
& $reaPython -S -B "$reaSource\app\rea_lab_worker.py" stop-executor --config "$reaState\server.json"
```

`$reaState` yeni proje-private NTFS dizinidir. `init` mevcut profile overwrite
yapmaz. Ürün manifesti yalnız `lab.file.sha256` sunar: boş parameter schema,
approved target catalog, en fazla 64 MiB DATA okuması. Çalışan başka bir analizi
veya VM'yi kullanmaya açmaz. Gateway'i Ctrl+C ile kapatmak executor'a kill değildir.

Windows: private_storage/process_owner/native_process/local_ipc/secrets ve
foreground service_lifecycle gerçek implementasyonlardır. `mcp_stdio`,
`static_native_tools`, `posix_native_guard`, `scm_service`, `directory_fsync`
**False**. Bounded native pipe I/O ve Job guard var; Ghidra stdio MCP session
portu veya tam Windows analiz araçları desteği yoktur. Lab Registry metadata
durumları bu diagnostic işlem nedeniyle `probe_verified` yapılmaz; W3 ayrıdır.

## W2b-B somut işleri

1. İki ayrı SCM servisi ve runtime pin: control/executor; desteklenen Python/OS/ABI
   matrisi, paket/hash doğrulaması ve project-local runtime dağıtımı.
2. Service SID/account seçimi; state/secret/pipe DACL enrollment, ayrı yetkili
   istemci SID'leri, credential rotation. W2b-A aynı user SID + SYSTEM profilidir.
3. SCM start/stop/readiness/drain/checkpoints, service dependency/restart policy;
   control restart native executor'ı öldürmemeli, executor loss unknown kalmalı.
4. Session 0 headless ve cross-session stop/IPC. Şimdiki `Local` stop event'i
   test edilen Windows session kapsamındadır; genel GUI/logon desteği sayılmaz.
5. Açık, geri alınabilir install/uninstall; profile/kanıtları koruma, runtime
   upgrade/code-pin migration ve service-account permission testleri.
6. Ayrı onaylı gerçek reboot/crash-recovery, güç kesintisi/disk hatası/AV-share
   uyuşmazlıkları ve uzun soak; receipt/artefakt tutarlılığı. Bu tur reboot yok.
7. Ayrı sonraki tool dilimi: Windows stdio MCP pipe session ve native adapter
   portları. IDA borrowed session sahipliği ve Ghidra exclusive lease korunmalı;
   W3 runtime smoke olmadan araç çalışır diye advertise edilmemeli.

## Birincil API kaynakları

- [Named pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights),
  [peer impersonation](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient).
- [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects),
  [suspended/breakaway process flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags).
- [LockFileEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex),
  [FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers),
  [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw).
- [Native boot information class header](https://github.com/winsiderss/systeminformer/blob/master/phnt/include/ntexapi.h),
  [NtQuerySystemInformation API](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation).
