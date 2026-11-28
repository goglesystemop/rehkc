# W2b-B — Kalıcı Windows Control / Executor servisleri

**Sonraki dilim:** [W3-A](WINDOWS-LAB-W3A.md) ayrı test servislerine borrowed
IDA read yolunu ekler. Aşağıdaki kalıcı W2b-B çifti ve journal'ı korunur.

2026-11-02–03; başlangıç `ab99e45`, dal `feat/local-orchestration-core`, temiz ağaç.
Önce **469 baseline testi** geçti. Sonuçlar ve hash bağlantıları:
[W2b-B kanıt manifesti](WINDOWS-LAB-W2BB-EVIDENCE.json).

Bu dilim mevcut Worker/executor mimarisine gerçek SCM lifecycle ekler. Ayrı
scheduler, TaskStore, EvidenceStore veya native journal oluşturulmadı. REHKC
0.4.0 masaüstüne yüklenmez; yeni, opt-in Windows laboratuvar servisleridir.

## Kalıcı kurulum

| Servis | Gerçek hesap | Rol |
|---|---|---|
| `REA-Lab-Executor` | `NT SERVICE\REA-Lab-Executor` | Session 0 native child Jobs, tek LabStore/SQLite yazarı, receipts ve artefaktlar |
| `REA-Lab-Control` | `NT SERVICE\REA-Lab-Control` | Session 0 authenticated proxy; executor'ı keşfeder; journal'ı açmaz, native child oluşturmaz |

İki hesap farklı sanal Windows hesaplarıdır ve farklı SID taşır. Virtual-account
SID'si burada ilgili Service SID ile aynıdır; hesap adı, SCM SID type ve fiilî
token SID ayrı ayrı doğrulanır. `SERVICE_WIN32_OWN_PROCESS` ile ayrı PID/lifecycle
kullanılır; iki ad taşıyan aynı hesaplı/shared-process wrapper değildir.

LocalSystem kullanılmaz. SCM `SERVICE_SID_TYPE_UNRESTRICTED` ve required privilege
listesi yalnız **SeChangeNotifyPrivilege** olarak ayarlanır. Gerçek token ve ACL
testleri SeDebug/SeImpersonate/SeBackup/SeRestore içermeyen servis hesaplarıyla
geçti. Installer, zaten mevcut admin token'ındaki SeRestore/SeBackup haklarını
yalnız yeni REA nesneleri için geçici açıp önceki duruma döndürür; LSA hesabı,
parola, kullanıcı hakkı veya mevcut SSH yetkileri değiştirilmez.

Her kurulum yeni `%ProgramData%\REA-Lab-<UUID>` kullanır. W2b-A profile ACL'leri
değiştirilmez; mevcut aynı adlı servis varsa takeover/overwrite reddedilir.
Kalıcı çift otomatik başlangıç, control için delayed automatic start ve bounded
recovery actions taşır: restart 1500 ms, restart 3000 ms, sonra none; reset 86400 s.
Normal başarılı stop, crash recovery olarak sunulmaz.

Son kalıcı aktivasyonda executor PID **4680**, control PID **7052**; ikisi de
RUNNING, Session 0 ve automatic olarak doğrulandı. İkinci SSH'de aynı PID'ler
korundu. Güncel app code identity:
`1b6e5f6b6d5610e06fe988f64717ddc9e551f5ce9f7b6247ac06bb19be07c303`.
Private runtime'da **963 dosya** hash/ACL ile yeniden doğrulandı; test script'leri
yoktur. Önceden açık Python/MCP PID'leri 8044/8108 ve IDA PID 7536 aynı başlangıç
zamanı/yolla korundu. Bunlar bu koşumun gözlemleridir; sabit servis PID'leri değildir.

Geliştirme sırasında bu fazın ilk kalıcı REA çifti son kaynakla değiştirildi:
eski receipt önce geri alınıp doğrulandı, yalnız kendi SCM kayıtları kaldırıldı;
eski runtime/journal/secret/artefakt dizini korundu. Yeni UUID profilinde yeni
çift kuruldu. Bu, genel amaçlı otomatik journal/versiyon migration'ı değildir;
W2b-A veya kullanıcı analiz profillerine geçiş uygulanmadı.

SCM **hard dependency kurulmaz**: böyle bir bağımlılık executor'ın control çalışırken
bağımsız durdurulmasını engeller. Bunun yerine control, SCM RUNNING + signed
executor readiness/kimlik/config/code pin'i sağlanana kadar hizmete hazır olmaz.
Executor dururken control canlı kalabilir; yanlış başarı üretmek yerine IPC
başarısız olur. Startup ve failure recovery sonsuz döngü değildir.

## Dosyalar ve mevcut çekirdeğe eklenen sınırlar

| Kaynak | Değişiklik |
|---|---|
| `rea_lab_scm.py` | SCM create/config/query/start/stop/delete, virtual-account lookup, recovery/privilege/SID/startup bilgileri |
| `rea_lab_service_policy.py` | OS bağımsız REA-only isim, role/account/SID, yeni root, hash, traversal ve bounded drain doğrulaması |
| `rea_lab_windows_security.py` | Yeni nesnelere scoped owner/DACL provisioning; exact protected ACL ve source/runtime handle kontrolü; geçici mevcut-token privilege kapsamı |
| `rea_lab_windows_service_install.py` | Yeni private runtime snapshot, hash manifest, ayrı state/secret, staged install, atomic create-intent ledger, own-service management ve kanıtları koruyan rollback/uninstall |
| `rea_lab_windows_service.py` | Gerçek StartServiceCtrlDispatcher/ServiceMain/HandlerEx, SCM status/checkpoint/readiness, bounded drain, Event Log ve journal lifecycle hook'ları |
| `rea_lab_windows_service_host.py` | Control-side SCM keşfi ve SID/HMAC/config/code pin; executor spawn veya SQLite okuması yok |
| `rea_lab_windows_ipc.py`, `rea_win32.py` | Enrolled peer SID'ler, explicit minimal pipe ACE, pinned server owner; identification-only thread-token query |
| `rea_lab_execution.py`, `rea_lab_worker.py` | StartPending admission/dispatch gate, ready/drain/store hook, bounded scoped diagnostics ve typed control audit; mevcut native scheduler/journal kullanılır |
| `rea_lab_protocol.py`, `rea_lab_client.py` | Trusted local profile için optional `expected_server_sid`; HMAC/nonce/lease/fence/wire anlamı aynı |
| `rea_lab_windows_process.py` | Trusted test callback'i ile gerçek child birth observation; mevcut suspended-before-Job ve cleanup kullanılır |

POSIX hosting varsayılanı, Ghidra exclusive lease, IDA borrowed-session kuralları,
TaskStore/RunCoordinator resume, atomik/idempotent evidence import ve Faz 3A
snapshot/no-NIC/cleanup/quarantine kapıları korunur.

## Runtime ve NTFS güvenliği

Operatörün mevcut onaylı Python **3.11.9 x64** kurulumu read-only kaynak olarak
alınır; exe/DLL/stdlib dosyaları yeni proje runtime'ına kopyalanıp SHA256 ile
doğrulanır. `site-packages`, test/cache dosyaları taşınmaz. Özel `python311._pth`,
`-I -S -B`, kendi prefix'i ve `site_loaded=False` gerçek serviste doğrulandı.
Bu kurulu Python/IDAPython'a paket ekleme veya güncelleme değildir. Hash doğrulaması
onaylı mevcut snapshot'ın bütünlüğünü bağlar; yeni bir vendor-signature audit'i
ya da en yeni Python sürümü iddiası değildir.

Kod/runtime owner'ı installer'dır; servis SID'leri yalnız read/execute alır.
Executor state/journal/secret yalnız executor SID + SYSTEM, control state/probe
secret yalnız control SID + SYSTEM, client profile/key yalnız operatör SID +
SYSTEM içindir. Control journal'a veya operator HMAC key'ine erişmez. Probe key'in
ayrı role-private kopyaları vardır. Genel ACL gevşetme veya chmod taklidi yoktur.

Source/dependency manifest hash'i SCM ImagePath'a pin edilir. Startup'ta dosya
hash'leri, exact owner/protected DACL, role config ve executor secret-content
fingerprint'i doğrulanır. Yanlış içerik/ACL admission öncesinde fail-closed olur.
Install intent dosyası secure temp + flush + atomic replace ile saklanır. Kısmi
kurulum silinmez: kendi create-intent/binary/account pin'leriyle geri alınabilir.
Uninstall yalnız kendi servis kayıtlarını kaldırır; runtime, journal, secret ve
kanıtları varsayılan olarak **silmez**.

## IPC ve yetki

Executor pipe'ı yalnız control Service SID'ini, control pipe'ı enrolled operator
SID'ini kabul eder. SYSTEM güvenilir sistem hesabı olarak DACL'dedir; uygulama
peer gate'i ayrıca enrolled SID gerektirir. Client ACE'si pipe instance oluşturma,
WRITE_DAC veya WRITE_OWNER vermez. Remote named-pipe erişimi kapalıdır; yeni ağ
portu/firewall/VM ağı yapılandırılmadı.

Server, gerçek impersonated token SID'ini identification-only seviyesinde okur.
Windows 8+ current-thread-token pseudo handle'ı yalnız query hakları sağlar;
SeImpersonate veya başka kullanıcının geniş yetkili token handle'ı gerekmez.
Farklı servis kimlikleri arasında bu yol gerçek Windows'ta test edildi.
Client ayrıca enrolled pipe owner SID + HMAC/nonce/worker ID doğrular; control
SCM PID'sini signed executor kimliğiyle uzlaştırır. PID/exit/file varlığı tek
başına completion değildir.

Control audit yalnız sabit lifecycle enum'unu kabul eder; probe grant native iş
yetkisi vermez. Diagnostics ayrı grant + güncel fence ister, run/realm/target ile
sınırlıdır. Başka run'ların lease holder'ları service-health çıktısına eklenmez.
Model/RPC'ye SCM install/stop, arbitrary PID, shell veya Python aracı açılmadı.

## Lifecycle, recovery ve kayıtlar

SCM callback yalnız stop event/status değiştirir; SQL, dosya, native işlem veya
join beklemez. START_PENDING/STOP_PENDING checkpoint ve wait hint ilerler. Ready
öncesinde yeni claim/iş kabul edilmez; eski accepted işler dahi dispatch edilmez.
Drain'de admission kapanır; aktif işler kendi bütçeleri içinde tamamlanabilir.

Drain bütçesi aşılırsa yalnız kendi service process'i hata ile sonlandırılır;
owned kill-on-close Job'lar kapanır. Güvenilir receipt'siz running iş yeni
executor'da **unknown** olur; resource reservation tutulur ve otomatik tekrar
yoktur. Normal stop/restart'ta completed receipt aynen geri alınır. Control crash
executor'ın native işini veya journal'ını durdurmaz.

Lifecycle olayları mevcut executor audit journal'ına ve classic Windows
Application Event Log'a yapılandırılmış JSON olarak yazılır. Control lifecycle
uygun olduğunda kendi dar probe grant'iyle aynı audit journal'ına yazılır;
executor yoksa Event Log kaydı ve audit-unavailable bilgisi kalır. Başka bir
journal/broker eklenmedi. Classic raw Event Log kayıtları gerçekten okundu;
özel yerelleştirilmiş message DLL dağıtımı yapılmadı.

## Gerçek Windows doğrulaması

İzole `REA-Test-*` çiftleri demand-start olarak kuruldu; test sonunda yalnız o
kayıtlar kaldırıldı. Kalıcı `REA-Lab-*` çiftinde test registry'si yoktur.
Source-known fixture'lar yalnız isolated manifest'te yüklenir; modelden module,
script veya command seçilmez. Bilinmeyen EXE/zararlı çalıştırılmadı.

12 gerçek SCM senaryosu:

1. Ayrı executor/control SCM start, START_PENDING gözlemi, early admission reddi.
2. Private runtime, ayrı SID/account, Session 0 ve tek required privilege.
3. Typed SHA256, valid receipt/artefakt ve duplicate OPERATION_ID → dispatch 1.
4. Runtime write / diğer role config / operator journal erişimi reddi; gerçek
   executor kimliğiyle control pipe'a erişim reddi.
5. Bozuk client secret, yanlış server SID, anonim token, direct-executor caller
   ve stale fence reddi.
6. Native wait sürerken control stop/start; aynı executor/child, aynı sonuç.
7. Native delay sırasında control crash; receipt completion zamanı yeni control
   ready zamanından **önce**; executor PID'si korunur.
8. Bağımsız executor normal stop: hızlı callback, STOP_PENDING checkpoint/drain,
   control PID'si korunur, restart sonrası receipt ve persistent nonce replay reddi.
9. Executor crash → unknown; aynı OPERATION_ID yeniden submit edilse dispatch 1.
10. Bounded drain deadline → kendi service failure/recovery; unknown ve tekrar etmeme.
11. Kontrollü runtime hash bozulması → startup/admission reddi; geri düzeltme
    sonrası eski receipt korunur.
12. Kısmi test kurulumundan yalnız kendi kayıtlarını rollback; kanıtlar korunur.

İkinci gerçek SSH bağlantısında aynı control/executor PID'leri, eski receipt ve
yeni hash işlemi doğrulandı; authentication LUID değişimi kaydedildi. Bu bir
**yeni SSH logon bağlamı** testidir. Her iki istemci terminal session'ı 0'dır;
mevcut interaktif IDA/user session'ı logoff yapılmadı. İnteraktif logoff veya
Windows reboot başarıyla test edilmiş gibi raporlanmaz.

Bir ara koşumun sonunda pasif installer/rollback bekleyişi control lease'ini
doldurdu; son diagnostics isteği doğru biçimde stale-fence reddi aldı. Test
istemcisi explicit reclaim ile düzeltildi; TTL/fencing gevşetilmedi. Ara kanıtlar
korundu. Son koşum, güncel kaynak hash'iyle tam geçti.

Foreground regresyonu iki ek sınır ortaya çıkardı: bağlantıyı erken kapatan pipe
istemcisi accept completion sırasında ERROR_BROKEN_PIPE üretebiliyordu; artık
yeni name-owning instance korunarak bu bağlantı atılır, listener yaşar. Process
teardown ise image/token sorgusunu kernel handle signalled olmadan önce
reddedebiliyordu. Bu hata yolunda aynı açık handle en fazla 1000 ms beklenir;
yalnız signalled ise exited kabul edilir. Canlı erişim reddi hâlâ hata/unknown'dır.
Bu liveness düzeltmesi completion receipt yerine geçmez. Eski koşumlar ve
başarısızlıkları manifestte ayrı tutulur; kanıtlar silinmedi.

Linux sonuçları: **469 eski + 13 yeni = 482 test / 33 suite**. Yeni Linux
testleri admission/queue/fence/realm/policy testleridir; Windows SCM çalıştırma
kanıtı değildir. Gerçek POSIX IDA/Ghidra native recovery ayrıca çalıştırıldı.
Son native run `f628fb06a36f40f9b9c1fb45ebd1352f`: yalnız kendi kontrol gateway'i
SIGKILL ile kesildi, aynı executor iki motorun receipt'ini korudu; her motorun
native dispatch sayısı **1**, duplicate submit/fetch aynı paketi döndürdü ve
yalnız test executor'ı normal drain ile kapandı. Bir önceki yardımcı koşumda
geliştirme sırasında kaynak pin'i değiştiği için management cleanup doğru biçimde
reddedildi; yalnız tam birth identity'si eşleşen test executor'ı ayrıca temizlendi.
Son koşum kaynak dondurularak baştan alındı; önceki sonuçlar ayrı tutulur.
Windows foreground regresyonu **19 testtir: 18 gerçek native/API testi ve
Windows üzerinde bir explicit hata enjeksiyon testi** (sonlanma yarışı). Yeni
pipe testi 64 erken bağlantı kopmasından sonra dinleyicinin çalıştığını doğrular.
İkinci SSH foreground recovery/cleanup ayrıca geçti. Kalıcı aktivasyon
sonuçları manifestte ayrı yer alır; native-only koşum yeni LLM/Planning/Critic testi sayılmaz.

## Yönetim

Yeni kurulum (yetkili operator, source checkout ve onaylı mevcut Python):

```powershell
& $python -S -B "$source\app\rea_lab_windows_service_install.py" install `
  --source $source --python-root $approvedPythonRoot --target $approvedInput `
  --pair REA-Lab --automatic
```

`install` yeni UUID root üretir ve mevcut isimleri değiştirmez. Çıktıdaki root
ile, aynı yetkili operatörün private runtime'ından:

```powershell
& "$reaRoot\runtime\python.exe" -I -S -B "$reaRoot\runtime\app\rea_lab_windows_service_install.py" start --root $reaRoot --role executor
& "$reaRoot\runtime\python.exe" -I -S -B "$reaRoot\runtime\app\rea_lab_windows_service_install.py" start --root $reaRoot --role control
& "$reaRoot\runtime\python.exe" -I -S -B "$reaRoot\runtime\app\rea_lab_windows_service_install.py" status --root $reaRoot
& "$reaRoot\runtime\python.exe" -I -S -B "$reaRoot\runtime\app\rea_lab_windows_service_install.py" verify --root $reaRoot
& "$reaRoot\runtime\python.exe" -I -S -B "$reaRoot\runtime\app\rea_lab_windows_service_install.py" restart --root $reaRoot --role control
& "$reaRoot\runtime\python.exe" -I -S -B "$reaRoot\runtime\app\rea_lab_windows_service_install.py" stop --root $reaRoot --role executor
# Açıkça kaldırılmak istenirse (state/kanıtlar korunur):
& "$reaRoot\runtime\python.exe" -I -S -B "$reaRoot\runtime\app\rea_lab_windows_service_install.py" uninstall --root $reaRoot
```

Client profile `$reaRoot\client\client.json` içindedir; HMAC key içeriklerini
sohbete/repoya kopyalamayın. Gerçek root, role/paket pin'leri ve raw kanıtlar
repo dışındaki `../orchestration-windows-w2bb/` sonuç dosyalarındadır.

## Kalan sınırlar ve W3

- Automatic/delayed-auto ve recovery **ayarları** gerçek SCM'den doğrulandı;
  reboot yapılmadı. Reboot/gerçek interaktif logoff, ortak IDA/user oturumunu
  etkileyeceği için ayrı bakım/onay işi olarak kalır.
- SQLite FULL + file flush + SHA256 + same-volume publication korunur. Directory
  fsync/volume flush/power loss/disk controller hatası garantisi verilmez; mevcut
  `storage_durability` limitation profili receipt'te korunur.
- Üretim registry'si yalnız `lab.file.sha256`; Windows Ghidra/RetDec/radare2,
  stdio MCP, IDA/Semantic/GUI yetenekleri tamamlandı denmez. Normal Windows VM116
  disposable malware sandbox yapılmadı; interneti kapatılmadı.
- W3'te ilk iş mevcut IDA MCP'nin dar read operasyonlarını service authority ve
  provenance zincirine bağlamaktır; borrowed GUI/MCP süreçleri Job'a alınmamalı.
  Ardından Windows stdio/native tool adapter'ları gerçek pipe/budget/cleanup
  testleriyle açılmalı; ölçülmemiş capabilities False kalmalıdır.
- Yeni hedef admission/transfer, farklı client SID enrollment ve gerekirse
  verified HTTPS connector ayrı typed işlerdir. Şimdiki servis endpoint'i local
  named pipe'tır; uzak erişim için ağ yapılandırması eklenmedi.
- Runtime/operation upgrade mevcut code/config pin'ini sessizce değiştiremez;
  journal/receipt koruyan açık migration gerekir. GUI ancak gerekirse ayrı,
  session-scoped Worker ile ele alınmalıdır.

GitHub push/release, 0.4.0 güncellemesi, mevcut SSH/IDA MCP/LM Studio servislerine
müdahale veya Proxmox VM donanım/ağ/snapshot değişikliği yapılmadı.

## Birincil API kaynakları

- [CreateService / virtual account](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew)
- [Required privileges](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_required_privileges_infow)
- [Current-thread token pseudo handle](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getcurrentthreadtoken)
- [Service status transitions](https://learn.microsoft.com/en-us/windows/win32/services/service-status-transitions)
